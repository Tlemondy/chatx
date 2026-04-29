# chatx

`chatx` is a small encrypted terminal chat app for personal devices connecting to a Mac mini server. It uses WSS for transport and libsodium for message encryption, signing, local key encryption, padding, and randomness.

This is for privacy-preserving messaging between your own devices. It is not designed for stealth, workplace monitoring bypass, malware, or covert network access.

## Local Setup

Install dependencies:

```sh
npm install
cp config.example.json config.json
```

Generate local TLS certificates:

```sh
mkdir -p certs
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout certs/localhost.key \
  -out certs/localhost.crt \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Start the server:

```sh
npm run server
```

Start clients in separate terminals:

```sh
npm start
```

The client prompts for `login` or `register`. Register creates an encrypted local identity file and refuses usernames already registered on the server. Login asks for your username and password. The raw private encryption key and raw signing key are never written to disk unencrypted.

In the client:

```text
/to bob
hello
```

For a group chat, each client creates a local group and sends one encrypted copy to each member:

```text
/group create friends alice bob charlie
hello everyone
```

To switch back to an existing group in the same client session:

```text
/groupto friends
```

## Mac Mini Server Setup

On the Mac mini:

1. Install Node.js 20 or newer.
2. Put this project in a local folder.
3. Run `npm install`.
4. Copy `config.example.json` to `config.json`.
5. Generate TLS certificates.
6. Start `npm run server`.

The server bind address is configurable:

```json
{
  "server": {
    "host": "127.0.0.1",
    "port": 8443
  }
}
```

The default host is localhost for safety. Change it only when you intend to accept connections from other devices.

## Sharing And Updates

For one-off sharing, zip the app without private data:

```sh
cd /Volumes/Kingston/Dev
zip -r chatx-share.zip chatx \
  -x "chatx/node_modules/*" \
  -x "chatx/data/*" \
  -x "chatx/certs/*"
```

Send `chatx-share.zip`. The recipient unzips it, installs dependencies, and starts a client:

```sh
cd chatx
npm install
npm start
```

For easier updates, publish the project to a Git repo and have each person install it with `git clone` instead of a zip. Then future updates are:

```sh
cd chatx
npm run update
```

`npm run update` runs `git pull --ff-only` and `npm install`, then the user restarts their client. This is intentionally user-triggered; the app does not silently change code on someone else's device.

Do not share private runtime files:

- `data/clients/*.identity.json`
- `data/server/*`
- `certs/*.key`

## Cloudflare Tunnel Setup

Cloudflare Tunnel lets the Mac mini keep `chatx` bound to localhost while `cloudflared` exposes it through a public `https://` / `wss://` hostname. This avoids router port forwarding.

Keep the server config bound to localhost:

```json
{
  "server": {
    "host": "127.0.0.1",
    "port": 8443,
    "tls": {
      "certFile": "certs/localhost.crt",
      "keyFile": "certs/localhost.key"
    },
    "allowPlainWs": false,
    "dataDir": "data/server"
  }
}
```

Start `chatx` on the Mac mini:

```sh
npm run server
```

In a second terminal, start a quick Cloudflare Tunnel:

```sh
cloudflared tunnel --url https://127.0.0.1:8443 --no-tls-verify
```

`cloudflared` prints a public hostname like:

```text
https://example-name.trycloudflare.com
```

Clients should use the same hostname with `wss://`:

```json
{
  "client": {
    "serverUrl": "wss://example-name.trycloudflare.com",
    "devModeAllowPlainWs": false,
    "tlsRejectUnauthorized": false
  }
}
```

Quick tunnels are useful for testing but the hostname changes. For regular use, create a named tunnel and route a hostname from a domain managed by Cloudflare:

```sh
cloudflared tunnel login
cloudflared tunnel create chatx
cloudflared tunnel route dns chatx chat.example.com
```

Create `~/.cloudflared/chatx.yml`:

```yaml
tunnel: chatx
credentials-file: /Users/YOUR_MAC_USER/.cloudflared/TUNNEL_ID.json

ingress:
  - hostname: chat.example.com
    service: https://127.0.0.1:8443
    originRequest:
      noTLSVerify: true
  - service: http_status:404
```

Run the named tunnel:

```sh
cloudflared tunnel --config ~/.cloudflared/chatx.yml run chatx
```

Then set clients to:

```json
{
  "client": {
    "serverUrl": "wss://chat.example.com",
    "devModeAllowPlainWs": false,
    "tlsRejectUnauthorized": true
  }
}
```

Cloudflare terminates the outer WSS connection at its edge and forwards traffic through the tunnel to the Mac mini. The application message body is still libsodium-encrypted before it reaches Cloudflare, so Cloudflare should only see WebSocket traffic containing ciphertext and opaque IDs, not plaintext chat contents. It can still observe connection metadata, timing, IP addresses, hostnames, and ciphertext sizes.

## TLS/WSS

The server uses WSS when `server.tls.certFile` and `server.tls.keyFile` are configured. It refuses plaintext WebSocket unless this is explicitly set:

```json
{
  "server": {
    "allowPlainWs": true
  },
  "client": {
    "serverUrl": "ws://127.0.0.1:8443",
    "devModeAllowPlainWs": true
  }
}
```

Use plaintext only for deliberate local development. Normal setup should use `wss://`.

## Metadata Reduction

Message transport and server message records contain:

- encrypted ciphertext
- opaque sender ID
- opaque recipient ID
- timestamp
- delivery status

Usernames are kept in the server user directory so clients can look up contacts, but usernames are not included in message payloads or message records. The server never receives private keys and never receives plaintext message bodies.

To clear stored server message records manually:

```sh
npm run clear:messages
```

This empties `data/server/messages.json`. It does not delete registered users, local identities, or saved local groups. Any undelivered queued messages on the server are lost.

Group chat is implemented as client-side fan-out with encrypted invites. The server does not store group records, group names, or group membership lists. It only sees the separate per-recipient encrypted messages needed to deliver group invites and group messages.

## Group Chat

Create a group in the client:

```text
/group create friends alice bob charlie
```

That creates a local group named `friends`, resolves each username to its public keys, sends each member an encrypted group invite, and sets the group as the active target. Type a message normally after that:

```text
hello friends
```

The invited clients automatically save the group after decrypting the invite. After that, each member can use:

```text
/groupto friends
```

The client sends a separately encrypted and signed packet to each group member. The encrypted payload includes the group name, an opaque group ID, and the message text. The server only sees normal opaque sender and recipient IDs plus ciphertext.

Useful group commands:

```text
/group create name user1 user2
/groupto name
/list groups
```

Groups are saved locally in an encrypted per-user groups file. If Alice creates a group with Bob and Charlie, Bob and Charlie receive encrypted invites and can then use `/groupto name` after future logins. Group names are visible after decryption on recipient clients, but not to the server.

## Optional Padding

Padding is enabled in the example config:

```json
{
  "padding": {
    "enabled": true,
    "buckets": [512, 1024, 2048, 4096]
  }
}
```

The client pads the plaintext envelope before libsodium public-key encryption. Padding is removed after decryption. Messages larger than the biggest bucket are still sent, but their size is less protected.

## Optional Delayed Sending

Enable random send delay:

```json
{
  "messageDelay": {
    "enabled": true,
    "minMs": 1000,
    "maxMs": 5000
  }
}
```

This reduces exact timing correlation but makes chat feel less immediate.

## Optional Cover Traffic

Cover traffic is disabled by default:

```json
{
  "coverTraffic": {
    "enabled": true,
    "minMs": 30000,
    "maxMs": 90000,
    "recipientUsername": "bob"
  }
}
```

The client sends encrypted dummy packets at random intervals. Dummy packets use the same encrypted envelope format as real messages and are ignored after decryption. The server can still see that a packet was sent between two opaque IDs.

## Message Signatures

Each identity has:

- a libsodium public-key encryption keypair
- a libsodium signing keypair

Outgoing encrypted message envelopes are signed. Recipients verify signatures using the sender public signing key. The client warns and discards messages when signature verification fails.

## Threat Model

This protects message contents from the server and from passive network observers. It also reduces some visible metadata by avoiding plaintext usernames in message records, using opaque IDs for routing, padding message sizes into buckets, and optionally delaying sends or adding dummy encrypted packets.

This does not make traffic invisible. The server can still observe connection times, IP addresses, opaque sender and recipient IDs, timestamps, delivery status, and ciphertext sizes. Cloudflare Tunnel avoids opening an inbound port on the Mac mini, but Cloudflare can still observe tunnel traffic metadata and the app-level ciphertext passing through its edge.

This does not protect users on compromised, keylogged, or heavily monitored devices. It does not hide the fact that the app is running. It does not bypass workplace monitoring or device management. It does not provide anonymity against a server operator who can correlate user registration records, connection timing, and network addresses.

No external cloud services or databases are used. Server state is stored as local JSON files under `data/server`.
