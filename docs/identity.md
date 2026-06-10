# Identity: How UniFi Teleport Authenticates You

Before Teleport can stitch together an encrypted tunnel to one of your consoles, it has to answer a deceptively hard question: *who are you, and which consoles are yours?* UniFi answers it with a clean federated-identity design - a single sign-on against your Ubiquiti account, a long-lived trusted session that survives restarts, and short-lived, role-scoped cloud credentials minted on demand. This page documents that flow as the first step of the connection, and notes where `telepy` - an independent client that performs the same handshake with your *own* account - plugs into it.

This is **step 1** of the connection. Once you hold cloud credentials, you use them to enumerate your consoles (see [directory.md](directory.md)) and to negotiate a peer-to-peer path to one of them (see [signaling.md](signaling.md)).

## The shape of the design

UniFi separates *identity* from *access* in a way that should feel familiar to anyone who has worked with modern cloud IAM:

- **Identity** lives at `sso.ui.com` - your Ubiquiti account, protected by a password and, ideally, multi-factor authentication. Proving your identity yields a **trusted-session cookie**.
- **Access** lives in AWS - the control plane (device directory, signaling) is a set of cloud APIs that expect requests signed with AWS Signature Version 4 (SigV4). You never get a static AWS key. Instead, you exchange your session for **temporary, scoped credentials** through Amazon Cognito.

The elegance is in the seam between those two halves: the federated exchange. Your password and MFA are spent *once* to establish a session; from then on, the session is silently traded for fresh, expiring cloud credentials. A leaked credential is useless within the hour, and the long-lived secret (the session cookie) never travels to the AWS data plane.

## The authentication flow

```
 You / telepy                sso.ui.com                 Cognito (AWS)
      │                          │                            │
      │  POST /login            │                            │
      │  {user, password}        │                            │
      │─────────────────────────▶│                            │
      │                          │                            │
      │   499 + UBIC_2FA         │   ── MFA challenge ──       │
      │◀─────────────────────────│                            │
      │                          │                            │
      │   ┌─ TOTP path ─────────┐│   ┌─ push path ───────────┐│
      │   │ POST /login         ││   │ (push already sent)    ││
      │   │ {user,password,token}│   │ poll mfa/push/poll-login│
      │   └─────────────────────┘│   │ until approved on phone││
      │                          │   └────────────────────────┘│
      │   200 + UBIC_AUTH        │                            │
      │◀─────────────────────────│   (trusted session cookie) │
      │                          │                            │
      │  ── cached to disk (0600), reused for months ──        │
      │                          │                            │
      │  POST create-credentials │                            │
      │  Cookie: UBIC_AUTH       │                            │
      │──────────────────────────┼───────────────────────────▶│
      │                          │                            │
      │   { identityId, accessKeyId, secretKey,                │
      │     sessionToken, expiration }                         │
      │◀──────────────────────────┴───────────────────────────│
      │                                                       │
      │  ── sign control-plane calls with SigV4 ──▶ directory / signaling
```

## Step 1 - Single sign-on against `sso.ui.com`

Authentication begins with one POST to the SSO login endpoint, carrying just your account email and password:

```http
POST https://sso.ui.com/api/sso/v1/login
Content-Type: application/json

{ "user": "you@example.com", "password": "••••••••" }
```

The response status tells the client exactly what to do next - the protocol is pleasantly self-describing:

- **`200 OK`** - the account has no MFA configured. The trusted session is already established; the response sets the session cookie and login is complete.
- **`499` (or `401`/`403`) with a `UBIC_2FA` cookie** - the password was accepted, but a second factor is required. The server returns an interim `UBIC_2FA` cookie that scopes the follow-up challenge, and the client proceeds to the MFA step.

The credential half of the handshake is deliberately minimal: a single round trip, with the password living only in the request body - never in a URL, header, or log line.

## Step 2 - Multi-factor authentication

This is where Ubiquiti's design is genuinely nice to use. The same challenge can be satisfied two ways, and you choose based on how your account is enrolled.

### One-tap push approval

If you have the UI mobile app, the *first* login POST already triggered a push notification to your phone. There is nothing more to type - you tap **"Yes, that's me"** and the client simply waits, polling a dedicated endpoint until the approval lands:

```http
GET https://sso.ui.com/api/sso/v1/user/self/mfa/push/poll-login
Cookie: UBIC_2FA=...
```

The client polls this on a short interval (every couple of seconds, up to a two-minute deadline). When you approve on the phone, the poll response upgrades the session and the long-lived `UBIC_AUTH` cookie appears. This is a lovely property of the protocol: the push factor requires no extra user input to the client at all, which is exactly what makes it suitable for an unattended, headless first login.

### Six-digit TOTP code

Alternatively - and this is the path automation usually prefers because it needs no second device in the loop - you re-submit the login request with a standard six-digit time-based one-time password:

```http
POST https://sso.ui.com/api/sso/v1/login
Content-Type: application/json
Cookie: UBIC_2FA=...

{ "user": "you@example.com", "password": "••••••••", "token": "123456" }
```

A `200` confirms the code and promotes the session. Like the password, the TOTP code travels only in the request body and is never logged.

## The trusted-session cookie (`UBIC_AUTH`)

Whichever MFA path you take, success is signalled by one thing: the server sets a **`UBIC_AUTH`** cookie on the `.ui.com` domain. This is the keystone of the whole design.

`UBIC_AUTH` is a **long-lived trusted session** - on the order of a year. It represents "this client, on this device, has fully authenticated (password *and* MFA)." Because it is durable, the expensive, interactive part of authentication happens exactly once. You log in, complete MFA, and then for months afterward the client can act on your behalf without prompting you again.

That durability is what makes **headless and automated use** practical. The session is persisted to a per-user config file with restrictive `0600` permissions and treated as a bearer-grade secret - anyone holding the cookie holds your session, so it lives on disk with the same care as a private key. A typical stored session looks like:

```json
{
  "cookies": { "UBIC_AUTH": "...", "UBIC_2FA": "..." },
  "domain": ".ui.com",
  "user": "you@example.com"
}
```

On any later run, the client loads this file and goes straight to minting cloud credentials - no password, no MFA prompt. A lightweight liveness check against `https://sso.ui.com/api/sso/v1/user/self` (a `200` means the session is still good) lets a client confirm validity before relying on it.

## Step 3 - Federating the session into short-lived cloud credentials

A session cookie proves *who you are*, but the UniFi control plane lives in AWS and speaks SigV4. The bridge between the two is a single "create credentials" call, authenticated by the `UBIC_AUTH` cookie:

```http
POST <create-credentials endpoint>
Cookie: UBIC_AUTH=...
Content-Type: application/json

{}
```

The response is a set of temporary AWS credentials issued through Cognito, scoped to your identity:

```json
{
  "identityId": "...:00000000-0000-0000-0000-000000000000",
  "accessKeyId": "ASIA...",
  "secretKey": "...",
  "sessionToken": "...",
  "expiration": 1700000000000
}
```

From here, every control-plane request - listing your consoles, opening a signaling channel - is signed with these keys using **SigV4**. If the call ever comes back `401`/`403`, the session has expired and the interactive login must be repeated; until then, credentials are simply re-minted whenever the previous set nears its `expiration`.

### Why short-lived, scoped credentials are the right call

This indirection is the part of the design most worth admiring:

- **Blast radius is bounded by time.** The AWS keys expire (the `expiration` timestamp is enforced). A credential captured from memory or a log is worthless within the hour, so there is no long-lived AWS secret to steal.
- **The durable secret never touches the data plane.** `UBIC_AUTH` is presented only to `sso.ui.com` to mint credentials; the AWS APIs only ever see disposable keys. Compromise of one layer does not hand over the other.
- **Authorization is scoped to your identity.** Cognito issues credentials tied to *your* `identityId` and an IAM role with exactly the permissions Teleport needs - no more. You cannot sign calls for someone else's account.
- **Re-minting is cheap and silent.** Because a fresh credential is one cookie-authenticated POST away, the client can keep rotating keys indefinitely without ever bothering you. Seamless re-use and short lifetimes usually pull against each other; federation gives you both.

This is textbook federated identity - a long-lived, MFA-backed identity assertion exchanged on demand for ephemeral, least-privilege access tokens - and it is genuinely well-built.

## Where this leads

With valid cloud credentials in hand, you are ready for the rest of the connection:

1. **[directory.md](directory.md)** - use the SigV4-signed APIs to enumerate the consoles your account owns and select the one named, say, `My Console`.
2. **[signaling.md](signaling.md)** - open a signaling channel to that console and negotiate the peer-to-peer tunnel.

Identity is the foundation everything else stands on; it is also the only step that ever requires your attention.

## How telepy implements this

`telepy` performs this exact flow against your own Ubiquiti account, as an independent, interoperable client:

- **`src/telepy/adapters/credentials/sso.py`** - `UiSsoClient` drives the SSO handshake: the password POST, the TOTP and push MFA paths (`login`, `_poll_push`), session persistence (`_persist`), and the credential exchange (`create_credentials`). `SsoCredentialsProvider` caches the minted `AwsCredentials` and re-mints them when they near expiry.
- **`src/telepy/adapters/credentials/session_store.py`** - `SessionStore` / `SessionData` persist the `UBIC_AUTH` trusted session to a per-user config file with `0600` permissions, enabling silent, headless re-use across runs.
- **`src/telepy/settings.py`** - `CloudConfig` resolves the UniFi cloud-access endpoints (region, Cognito credentials provider, API gateways) that this flow signs against; `Settings` holds the per-run knobs the CLI and library callers pass into the composition root.
