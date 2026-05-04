# chatx

`chatx` is a terminal-based encrypted chat application. It uses secure WebSockets for transport and libsodium for message encryption, signatures, local key encryption, padding, and randomness.

The server routes encrypted packets only. It never receives plaintext message bodies or private keys.

This project is intended for privacy-preserving messaging between trusted personal devices. It is not designed for stealth, workplace monitoring bypass, malware, covert access, or evading network administration.

## Features

- End-to-end encrypted direct messages
- Client-side group chat with encrypted group invites
- Message signatures and verification
- Encrypted local identity files
- Optional message padding
- Optional delayed sending
- Optional encrypted cover traffic
- WSS/TLS by default
- Local JSON storage only
- Configurable server host and port
- Optional Cloudflare Tunnel deployment

## Requirements

- Node.js 20 or newer
- npm
- OpenSSL for local development certificates
- Optional: `cloudflared` for Cloudflare Tunnel deployment

## Installation

```sh
git clone REPOSITORY_URL chatx
cd chatx
npm install
cp config.example.json config.json
```

If you received the project as a zip, unzip it, enter the `chatx` directory, then run:

```sh
npm install
cp config.example.json config.json
```

## TLS Certificates

For local development, generate a self-signed certificate:

```sh
mkdir -p certs
openssl req -x509 -newkey rsa:4096 -nodes \
  -keyout certs/localhost.key \
  -out certs/localhost.crt \
  -days 365 \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

The example config uses these files:

```json
{
  "server": {
    "tls": {
      "certFile": "certs/localhost.crt",
      "keyFile": "certs/localhost.key"
    }
  }
}
```

## Running The Server

Start the server:

```sh
npm run server
```

By default, the server binds to localhost:

```json
{
  "server": {
    "host": "127.0.0.1",
    "port": 8443
  }
}
```

Keep the default localhost bind unless you explicitly intend to expose the server on another interface.

## Running The Client

Start the client:

```sh
npm start
```

The client prompts for:

```text
login
```

or:

```text
register
```

Registration creates an encrypted local identity file. Login asks for the username and password for that local identity. After the first successful login, the client remembers the last local username on this device and uses it automatically on the next `npm start`.

The identity password is still required unless you provide it through the configured environment variable. By default:

```sh
CHATX_PASSPHRASE='your password' npm start
```

Private encryption and signing keys stay local and are stored encrypted at rest.

## Direct Messages

Select a recipient:

```text
/to alice
```

Send a message by typing normally:

```text
hello
```

Useful commands:

```text
/help
/login
/whoami
/lookup username
/to username
/target
/quit
```

After selecting a recipient, sent messages are echoed locally as:

```text
yourname -> alice: hello
```

## Group Chat

Create a group:

```text
/group create friends alice bob charlie
```

The creator resolves each username, saves the group locally, and sends every listed member an encrypted group invite.

Invited clients automatically save the group after decrypting the invite. Members can then switch to the group with:

```text
/groupto friends
```

List saved groups:

```text
/list groups
```

Leave a saved group on the current device:

```text
/leave friends
```

Group messages are sent as separate encrypted packets to each member. The server does not store group names or group membership lists.

After login, saved groups are displayed automatically. Sent group messages are echoed locally as:

```text
[friends] yourname: hello everyone
```

Use `/to username` to switch from a group back to a direct message. Use `/groupto name` to switch between groups.

## Client Commands

The client includes an in-app help screen:

```text
/help
```

Commands:

```text
/help                         Show command help.
/clear                        Clear the terminal display locally.
/login                        Show the logged-in username and current target.
/whoami                       Alias for /login.
/lookup username              Fetch and cache a user public profile.
/to username                  Switch to a direct message target.
/target                       Show the current send target.
/group create name user...    Create a local group and send encrypted invites.
/groupto name                 Switch to a saved group.
/group name                   Alias for /groupto name.
/list groups                  List saved groups.
/groups                       Alias for /list groups.
/leave name                   Remove a saved group from this device.
/group leave name             Alias for /leave name.
/quit                         Close the client.
```

The prompt shows the current target:

```text
alice [to:bob]>
alice [group:friends]>
alice [no target]>
```

## Updates

If installed from Git:

```sh
cd chatx
npm run update
```

Then restart the client or server.

If installed from a zip, replace the application files with a newer zip. Preserve local runtime data if needed:

```text
data/clients/*.identity.json
data/clients/*.groups.json
```

Do not share private runtime files:

```text
data/clients/*.identity.json
data/clients/*.groups.json
data/server/*
certs/*.key
```

## Clearing Server Storage

The server stores encrypted message records in:

```text
data/server/messages.json
```

To clear stored server message records:

```sh
npm run clear:messages
```

This does not delete registered users, local identities, or saved local groups. Any undelivered queued messages on the server are lost.

Stop the server before wiping data. To wipe all registered server users and stored server messages:

```sh
npm run wipe:server -- --yes
```

This resets the server database only. Local client identities and saved groups remain under `data/clients`.

## Cloudflare Tunnel Deployment

Cloudflare Tunnel can expose a localhost-bound server through a stable public WSS hostname without opening an inbound router port.

Keep the chat server bound to localhost:

```json
{
  "server": {
    "host": "127.0.0.1",
    "port": 8443
  }
}
```

Create a named tunnel:

```sh
cloudflared tunnel login
cloudflared tunnel create chatx
cloudflared tunnel route dns chatx chat.example.com
```

Create `~/.cloudflared/chatx.yml`:

```yaml
tunnel: chatx
credentials-file: /path/to/.cloudflared/TUNNEL_ID.json

ingress:
  - hostname: chat.example.com
    service: https://127.0.0.1:8443
    originRequest:
      noTLSVerify: true
  - service: http_status:404
```

Run the tunnel:

```sh
cloudflared tunnel --config ~/.cloudflared/chatx.yml run chatx
```

Set clients to use the tunnel hostname:

```json
{
  "client": {
    "serverUrl": "wss://chat.example.com"
  }
}
```

Cloudflare terminates the outer WSS connection at its edge and forwards traffic through the tunnel. Chat message contents are still encrypted by the application before they reach Cloudflare, but Cloudflare can observe connection metadata, timing, hostnames, IP addresses, and ciphertext sizes.

The server sends WebSocket keepalive pings every `server.keepAliveIntervalMs` milliseconds, defaulting to `30000`, so idle clients stay connected through network and proxy timeouts.

## Plain WebSocket Development Mode

Plain `ws://` is refused unless explicitly enabled in config:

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

Use this only for deliberate local development.

## Privacy Model

The server message records contain:

- encrypted ciphertext
- opaque sender ID
- opaque recipient ID
- timestamp
- delivery status

Usernames are stored separately in the server user directory for contact lookup. Usernames are not included in message records.

Group chat uses encrypted client-side invites and client-side fan-out. The server does not need group records, group names, or group membership lists.

## Optional Metadata Reduction

Padding can reduce message-size leakage:

```json
{
  "padding": {
    "enabled": true,
    "buckets": [512, 1024, 2048, 4096]
  }
}
```

Delayed sending can reduce exact timing correlation:

```json
{
  "messageDelay": {
    "enabled": true,
    "minMs": 1000,
    "maxMs": 5000
  }
}
```

Cover traffic can send encrypted dummy packets:

```json
{
  "coverTraffic": {
    "enabled": true,
    "minMs": 30000,
    "maxMs": 90000,
    "recipientUsername": "alice"
  }
}
```

Cover traffic is disabled by default.

## Threat Model

This protects message contents from the server and from passive network observers. It reduces some metadata leakage by using opaque transport IDs, avoiding plaintext usernames in message records, padding encrypted payloads, optionally delaying sends, and optionally sending encrypted dummy packets.

This does not make traffic invisible. The server can still observe connection times, opaque sender and recipient IDs, timestamps, delivery status, and ciphertext sizes. Network intermediaries can still observe that traffic exists.

This does not protect users on compromised, keylogged, or heavily monitored devices. It does not hide that the application is running. It does not provide anonymity against an operator who can correlate registration data, connection timing, and network metadata.

No external databases are used. Server state is stored as local JSON files under `data/server`.
