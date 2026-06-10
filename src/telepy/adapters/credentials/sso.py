"""UI SSO credentials adapter - the standalone (no-WiFiman) authentication path.

Architectural role: an adapter on the `CredentialsProvider` port. It drives the
vendor's single sign-on endpoints to obtain a long-lived trusted-session cookie
and, on demand, exchanges that cookie for short-lived AWS Cognito credentials
used to sign control-plane requests with SigV4.

Protocol (interactive SSO + MFA, observed against the live service):
  POST sso.ui.com/api/sso/v1/login {user, password}          -> 499 + UBIC_2FA   (MFA challenge)
  POST sso.ui.com/api/sso/v1/login {user, password, token}   -> 200 + UBIC_AUTH  (6-digit TOTP)
  POST <create-credentials> with UBIC_AUTH                    -> {identityId, accessKeyId, ...}

The UBIC_AUTH cookie is a multi-month trusted session: the user logs in once
(completing MFA via TOTP or push approval), the session is cached locally, and
short-lived AWS credentials are re-minted from it on demand without re-prompting.

Security: the password and TOTP code are never logged; error messages truncate
upstream response bodies to avoid leaking sensitive payloads.
"""

from __future__ import annotations

import time

import httpx

from ...domain.errors import AuthError
from ...domain.models import AwsCredentials
from ...settings import SSO_SELF_URL
from .session_store import SessionData, SessionStore

SSO_LOGIN_URL = "https://sso.ui.com/api/sso/v1/login"
SSO_PUSH_POLL_URL = "https://sso.ui.com/api/sso/v1/user/self/mfa/push/poll-login"
PUSH_POLL_INTERVAL = 2.0
PUSH_POLL_TIMEOUT = 120.0


class MfaRequired(AuthError):
    """Raised when the account has MFA enabled and no second factor was supplied.

    The caller should re-invoke ``login()`` with a 6-digit ``totp`` code or with
    ``use_push=True`` to complete the challenge.
    """


class UiSsoClient:
    """Drives the UI SSO endpoints: login (+MFA), session persistence, credential minting.

    Responsibilities:
      - Perform the interactive login handshake, completing MFA via TOTP or push.
      - Persist the resulting trusted-session cookies via the injected `SessionStore`.
      - Exchange the cached session for short-lived AWS credentials on demand.

    Security notes: credentials and TOTP codes are passed only in request bodies
    and are never logged. The persisted session is delegated to `SessionStore`,
    which writes it with 0600 permissions.
    """

    def __init__(self, create_credentials_url: str, store: SessionStore | None = None) -> None:
        self.create_credentials_url = create_credentials_url
        self.store = store or SessionStore()

    def _client(self, data: SessionData | None = None) -> httpx.Client:
        c = httpx.Client(
            timeout=30, follow_redirects=True, headers={"User-Agent": "telepy/0.1", "Content-Type": "application/json"}
        )
        if data:
            for name, value in data.cookies.items():
                c.cookies.set(name, value, domain=data.domain)
        return c

    def login(
        self,
        user: str,
        password: str,
        totp: str | None = None,
        use_push: bool = False,
        poll_timeout: float = PUSH_POLL_TIMEOUT,
    ) -> None:
        """Perform the SSO login handshake and persist the trusted session.

        The first POST sends username + password. The response selects the path:
          - No MFA configured -> 200; the session is persisted immediately.
          - `totp` supplied    -> a second POST completes the 6-digit challenge.
          - `use_push=True`    -> the first POST already triggered the push
                                  notification; poll until the user approves it.
          - Otherwise          -> raise `MfaRequired` so the caller can prompt.

        Args:
            user: SSO account identifier (email).
            password: SSO account password.
            totp: Optional 6-digit TOTP second factor.
            use_push: Complete MFA via push approval instead of a TOTP code.
            poll_timeout: Seconds to wait for push approval (reserved; the
                internal poll uses PUSH_POLL_TIMEOUT).

        Raises:
            MfaRequired: MFA is required and no second factor was provided.
            AuthError: The login or MFA step failed, or no session cookie was set.
        """
        # Step 1: submit credentials. A 200 here means the account has no MFA.
        c = self._client()
        r = c.post(SSO_LOGIN_URL, json={"user": user, "password": password})
        if r.status_code == 200:
            self._persist(c, user)
            return
        if r.status_code not in (499, 401, 403) and "2fa" not in r.text.lower():
            raise AuthError(f"login failed: HTTP {r.status_code} {r.text[:200]}")

        if totp:
            r2 = c.post(SSO_LOGIN_URL, json={"user": user, "password": password, "token": totp})
            if r2.status_code != 200:
                raise AuthError(f"MFA login failed: HTTP {r2.status_code} {r2.text[:200]}")
            self._persist(c, user)
            return
        if use_push:
            self._poll_push(c)  # the password POST already sent the push
            self._persist(c, user)
            return
        raise MfaRequired("MFA required - provide a 6-digit code or use push")

    def _poll_push(self, c: httpx.Client, timeout: float = PUSH_POLL_TIMEOUT) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r = c.get(SSO_PUSH_POLL_URL)
            if c.cookies.get("UBIC_AUTH") or (r.status_code == 200 and "username" in r.text):
                return
            time.sleep(PUSH_POLL_INTERVAL)
        raise AuthError("push approval timed out - tap 'Yes, that's me' in the UI app")

    def _persist(self, c: httpx.Client, user: str) -> None:
        cookies = {name: c.cookies.get(name) for name in ("UBIC_AUTH", "UBIC_2FA") if c.cookies.get(name)}
        if "UBIC_AUTH" not in cookies:
            raise AuthError("login succeeded but no UBIC_AUTH cookie was set")
        self.store.save(SessionData(cookies=cookies, user=user))

    def create_credentials(self) -> AwsCredentials:
        data = self.store.load()
        if data.is_empty():
            raise AuthError("no cached SSO session - run `telepy login` first")
        with self._client(data) as c:
            r = c.post(self.create_credentials_url, json={})
            if r.status_code in (401, 403):
                raise AuthError("SSO session expired - run `telepy login` again")
            if r.status_code != 200:
                raise AuthError(f"create-credentials -> HTTP {r.status_code}: {r.text[:200]}")
            j = r.json()
        try:
            return AwsCredentials(
                identity_id=j["identityId"],
                access_key_id=j["accessKeyId"],
                secret_key=j["secretKey"],
                session_token=j["sessionToken"],
                expiration_ms=int(j.get("expiration", 0)),
            )
        except KeyError as e:
            raise AuthError(f"unexpected create-credentials body (missing {e})") from e

    def validate(self) -> bool:
        data = self.store.load()
        if data.is_empty():
            return False
        with self._client(data) as c:
            return c.get(SSO_SELF_URL).status_code == 200


class SsoCredentialsProvider:
    """CredentialsProvider port backed by a cached UI SSO session."""

    def __init__(self, client: UiSsoClient) -> None:
        self._client = client
        self._cache: AwsCredentials | None = None

    def aws_credentials(self) -> AwsCredentials:
        if self._cache and not self._cache.expired:
            return self._cache
        self._cache = self._client.create_credentials()
        return self._cache
