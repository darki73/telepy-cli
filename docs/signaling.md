# How UniFi Teleport's Connection Signaling Works

UniFi Teleport lets a client reach a console (a UniFi gateway / Cloud Key) that
sits behind NAT with no public address, and bring up a WireGuard tunnel to it
from anywhere. Before a single WireGuard packet flows, the two sides have to find
each other and agree on keys, addresses, and NAT-traversal candidates. That
negotiation is **signaling**, and it is the elegant part of the design.

The clever insight is that signaling needs to do two quite different things, so
Teleport uses **two complementary cloud transports**, each chosen for what it is
uniquely good at:

1. **A cloud message bus** - AWS IoT Core MQTT over an authenticated WebSocket.
   This is the only thing that can deliver a request *to a console with no public
   endpoint*: the console keeps a standing subscription to its own topics on the
   broker, so the cloud can push a message to it at any time. Teleport rides this
   bus to tunnel a normal HTTP request straight into the console's local Network
   API, as if the caller were on the console's LAN.

2. **Cloud HTTPS RPCs** - SigV4-signed calls to a stateless teleport broker using
   a submit-then-poll pattern. This is where the ICE/connect exchange happens: a
   request whose answer the console produces asynchronously, where a request/reply
   REST shape with a correlation id is the natural fit.

telepy is an independent, interoperable client that speaks this same protocol
using the user's *own* UniFi account credentials. This document describes the
protocol itself.

## The two transports at a glance

| Concern | Transport | Why this transport |
| --- | --- | --- |
| Reach a console with no public address | AWS IoT MQTT (SigV4 WebSocket) | Console holds a live subscription; cloud can push to it |
| Tunnel an HTTP call into the console's local API | ucp4 frames over MQTT | Compact, self-describing HTTP-over-MQTT envelope |
| ICE config + peer/key exchange | Cloud HTTPS RPC (SigV4, `execute-api`) | Async result; submit-then-poll request/reply |

Both transports authenticate with the same temporary AWS credentials minted for
the signed-in UniFi identity: the MQTT WebSocket is SigV4-signed for AWS IoT, and
each HTTPS RPC is SigV4-signed for API Gateway IAM auth (service `execute-api`).

## The ucp4 framing - HTTP tunneled over MQTT

To talk to a console's Network API without a route to it, Teleport tunnels an
HTTP-style request/response over MQTT using a compact framing called **ucp4**.
A ucp4 payload is one or more length-prefixed frames:

```
[b0][b1][b2][00][uint32 length, big-endian] + zlib(JSON)
```

The three leading type bytes identify the frame kind, the 32-bit big-endian
length declares the compressed body size, and the body itself is a zlib-compressed
compact JSON document. A tunneled HTTP message is exactly **two frames**:

- an **envelope** frame (`01 01 01`) carrying the HTTP-level metadata, and
- a **body** frame (`02 03 01`) carrying the JSON request/response body.

The envelope is what makes this feel like HTTP. A request envelope looks like:

```json
{
  "type": "httpRequest",
  "method": "POST",
  "path": "/proxy/network/v2/api/site/default/teleport/access-request",
  "id": "11111111-1111-1111-1111-111111111111",
  "headers": { "content-type": "application/json" }
}
```

The matching response envelope carries the status back the same way (e.g.
`{"statusCode": 200, "headers": {...}}`), and its body frame holds the JSON
result. The `id` is a correlation id that ties the request, the response, and the
MQTT topic pair together.

### Topic addressing and correlation

Each tunneled call gets a fresh `req_id`, and that id is woven directly into the
MQTT topic names so the broker can route the request to the right console and the
reply back to the right caller:

```
publish    client/{identity}/device/{console}/ucp4/{req_id}    (request  → console)
subscribe  client/{identity}/{console}/ucp4/{req_id}           (response ← console)
```

The client subscribes to the response topic, publishes the ucp4 request payload,
and blocks until the first message arrives on the response topic - a clean
request/response RPC built on top of pub/sub.

## The logical exchange

Bringing up a tunnel is a three-step negotiation. The first step rides the MQTT
console tunnel; the last two ride the cloud HTTPS RPC.

```mermaid
sequenceDiagram
    participant C as Client (telepy)
    participant B as Cloud (IoT MQTT + HTTPS broker)
    participant K as Console ("My Console")

    Note over C,K: 1. access-request - over MQTT console tunnel
    C->>B: publish ucp4 POST .../teleport/access-request<br/>{client_id, client_name}
    B->>K: deliver to console's standing subscription
    K-->>B: ucp4 response {secret, token}
    B-->>C: response on client/{identity}/{console}/ucp4/{req_id}

    Note over C,K: 2. GET_ICE_CONFIGURATION - over cloud HTTPS RPC
    C->>B: POST /teleport {token, payload:{request_type:"GET_ICE_CONFIGURATION", secret}}
    B-->>C: {teleportRequestId}
    loop poll until ready
        C->>B: GET /teleport/{teleportRequestId}
        B-->>C: 404/202 (not ready) ... then 200 {response_type, ice_configuration[]}
    end

    Note over C,K: 3. CONNECT - over cloud HTTPS RPC
    C->>B: POST /teleport {token, payload:{request_type:"CONNECT", secret,<br/>client_name, client_info}}
    B->>K: console computes the answer
    B-->>C: {teleportRequestId}
    loop poll until ready
        C->>B: GET /teleport/{teleportRequestId}
        B-->>C: 200 {response_type, server_info, client_ip, dns_addrs}
    end
    Note over C,K: both sides now have keys + candidates → WireGuard tunnel
```

### Step 1 - access-request (MQTT console tunnel)

The client introduces itself to the console and asks for permission to start a
teleport session. This is a tunneled HTTP `POST` to the console's local Network
API path `/proxy/network/v2/api/site/default/teleport/access-request`:

```json
{
  "client_id": "client-aaaaaaaa",
  "client_name": "My Laptop"
}
```

The console replies with a **per-session secret** and a **token**:

```json
{
  "secret": "s3cr3t-session-value",
  "token": "session-token-value"
}
```

This pair is the credential for the rest of the negotiation. The `token` scopes
the subsequent cloud RPCs to this session; the `secret` is echoed back into each
RPC so the console can correlate the cloud-side exchange with the access grant it
just issued over the tunnel. This neatly stitches the two transports together -
the secret minted on the MQTT side authorizes the HTTPS side.

### Step 2 - GET_ICE_CONFIGURATION (cloud HTTPS RPC)

With a session in hand, the client asks the broker for the ICE server list it
should use for NAT traversal. Every cloud RPC follows the same submit-then-poll
shape: a signed `POST /teleport` returns a `teleportRequestId`, and the client
polls `GET /teleport/{teleportRequestId}` until the answer is ready (treating
`404`/`202`/`204` as "not ready yet").

Submit:

```json
{
  "token": "session-token-value",
  "payload": {
    "request_type": "GET_ICE_CONFIGURATION",
    "secret": "s3cr3t-session-value"
  }
}
```

Polled result:

```json
{
  "response_type": "ICE_CONFIGURATION",
  "ice_configuration": [
    {
      "urls": ["stun:stun.example.net:3478"]
    },
    {
      "urls": ["turn:turn.example.net:3478?transport=udp"],
      "username": "turn-user",
      "credential": "turn-pass"
    }
  ]
}
```

These STUN/TURN servers are what both peers use to gather reachable candidates.

### Step 3 - CONNECT (cloud HTTPS RPC)

This is the heart of the exchange: the client offers its half of the WireGuard +
ICE handshake, and the console answers with its half plus the assigned tunnel
addressing. Same submit-then-poll RPC, `request_type: "CONNECT"`.

Submit - the client **offers** its public key, its ICE candidates, and the
session secret:

```json
{
  "token": "session-token-value",
  "payload": {
    "request_type": "CONNECT",
    "secret": "s3cr3t-session-value",
    "client_name": "My Laptop",
    "client_info": {
      "wg_pub_key": "ClientWireGuardPublicKeyBase64=",
      "peer_desc": {
        "candidates": [
          { "type": "host",  "addr": "192.0.2.10:51820" },
          { "type": "srflx", "addr": "198.51.100.7:51820" }
        ]
      },
      "stun_session_secret": "stun-session-value"
    }
  }
}
```

Polled result - the console **answers** with its own public key, the client's
assigned tunnel address and DNS, its own candidates, and the keepalive endpoint:

```json
{
  "response_type": "CONNECT",
  "client_ip": "10.99.0.2",
  "dns_addrs": ["10.99.0.1"],
  "server_info": {
    "wg_pub_key": "ServerWireGuardPublicKeyBase64=",
    "tunnel_addr": "10.99.0.0",
    "tunnel_mask": 24,
    "udp_echo_addr": "203.0.113.5",
    "udp_echo_port": 51820,
    "peer_desc": {
      "is_master": true,
      "candidates": [
        { "type": "host",  "addr": "192.0.2.20:51820" },
        { "type": "srflx", "addr": "203.0.113.5:51820" }
      ]
    }
  }
}
```

After this single round trip both ends know:

- **each other's WireGuard public keys** - enough to encrypt the tunnel,
- **each other's ICE candidates** - enough to punch through NAT and find a path,
- the **client's assigned address** (`client_ip`), the **tunnel subnet**
  (`tunnel_addr`/`tunnel_mask`), and **DNS** to use inside it, and
- the **keepalive / UDP echo endpoint** (`udp_echo_addr`:`udp_echo_port`) that
  keeps the NAT binding alive.

That is everything required to stand up the WireGuard interface and start
forwarding traffic. The signaling negotiation is complete.

## Why two transports is the right design

The split is principled, not incidental. The console is unaddressable from the
public internet, so the *first* contact must come over a channel the console is
already attached to - the MQTT bus, where it holds a live subscription. But once
a session exists, the ICE/connect exchange is a request whose answer is computed
asynchronously and is naturally request/reply, so a stateless signed HTTPS RPC
with a correlation id and a poll loop is cleaner than threading it back through
pub/sub. Each transport is used exactly where it shines, and the per-session
`secret`/`token` minted on the MQTT side is the thread that ties the HTTPS side
back to the authorized session.

## How telepy implements this

telepy mirrors this protocol with one driven adapter per transport behind a
single `TeleportSignaling` port:

- **`src/telepy/adapters/signaling/ucp4.py`** - the ucp4 wire codec. Pure
  zlib + JSON framing with no I/O: `encode_http_request` builds the two-frame
  envelope/body payload and `decode_http_response` parses the reply, so it stays
  dependency-free and unit-testable.
- **`src/telepy/adapters/signaling/mqtt.py`** - `MqttSignaling`, the AWS IoT
  (SigV4 WebSocket) console tunnel. Owns the MQTT connection, manages the
  `ucp4/{req_id}` request/response topics, and implements `access_request` by
  tunneling the HTTP `POST` to the console's Network API.
- **`src/telepy/adapters/signaling/cloud.py`** - `CloudTeleportApi`, the SigV4
  HTTPS broker client. Implements the `GET_ICE_CONFIGURATION` and `CONNECT`
  operations with the shared submit-then-poll `_rpc`/`_poll` machinery.
- **`src/telepy/adapters/signaling/composite.py`** - `CompositeSignaling`, which
  fans each port operation out to the transport that serves it (`access-request`
  to MQTT, `GET_ICE_CONFIGURATION`/`CONNECT` to HTTPS) and owns both delegates'
  lifecycles.
