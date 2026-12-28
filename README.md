# Asius API

Backend services for [Asius](https://asius.ai) devices and the [Asius app](https://app.asius.ai).
The services connect devices to apps, register devices, and store encrypted drive recordings.

| Service | Production URL | Source | Runtime |
| --- | --- | --- | --- |
| API | `https://api.asius.ai` | [`api/`](api) | Cloudflare Worker with Durable Objects |
| Storage | `https://storage.asius.ai` | [`storage/`](storage) | Cloudflare Worker with R2, or a self-hosted Bun server |

## How it works

```mermaid
flowchart LR
  app[Asius app] <-->|encrypted messages| gw
  dev[Device] <-->|encrypted messages| gw
  gw[API<br/>api.asius.ai] --> mapbox[Mapbox]
  gw --> turn[Cloudflare TURN]
  dev -->|encrypted uploads| st[Storage<br/>storage.asius.ai or self-hosted]
  app -->|signed downloads| st
  st -->|registration check| gw
```

- **Identity.** Each device and app has an ML-DSA-65 key pair. Its address is a hash of the public key.
  The services authenticate signed requests. They have no accounts or passwords.
- **Relay.** The API forwards messages between a device and its paired apps. Peers encrypt messages end to end.
  The API sees identities, timing, and message sizes, but not content.
  After connect, the device sends a volatile room `allowlist` of paired peer addresses and one-time admission tokens. The API rejects unknown peers before upgrade unless an admission is active.
  Relay rooms do not require registration.
- **Registration.** Each device registers once with a device-signed request carrying the accepted terms version.
  A new registration also needs a Cloudflare Turnstile token in the `asius-turnstile-token` header (the device signs the body, not this header).
  The app gets the token from the `/v1/registration/verify?device=<address>` frame and passes it to the device.
  The token must pass siteverify for action `register-device`, a hostname in `TURNSTILE_HOSTNAMES`, and cData equal to the device address.
  Without the Turnstile settings, registration fails closed. A registered device needs no token.
  The API limits new registrations to 5 per IP per hour before siteverify. Only verified registrations count toward the daily global quota, so failed tokens cannot use it up.
  Daily global quotas also cover the paid services (TURN and navigation).
  Storage, TURN, and navigation require a registered device.
- **Recordings.** Devices encrypt recordings before upload by default. Storage holds ciphertext and enforces quotas, retention, sharing, and public links.
- **Bring your own storage.** A device can upload to a server that you operate. The API tells route viewers where each device stores its routes.

## Endpoints

### API

| Path | Purpose |
| --- | --- |
| `GET /health`, `GET /openapi.json` | Service status and OpenAPI 3.1 schema. |
| `GET /v1/devices/{address}/relay/{identity}` | WebSocket relay room. `{address}` is the device address. Peers sign a challenge to join; the device controls access with a volatile `allowlist`. |
| `GET /v1/pairing/{session}/{identity}` | Short-lived WebSocket room for QR pairing handoff between apps. |
| `GET /v1/registration/config` | Registration terms and configuration status (`configured`: Turnstile is set up). |
| `GET /v1/registration/verify?device={address}` | Turnstile frame for one device. It posts `{ type: 'asius-verification', device, token }` to its parent window. |
| `GET /v1/devices/{address}/registration` | Registration state of a device. |
| `POST /v1/devices/{address}/registration` | Register a device with a device-signed request, the accepted terms version, and a Turnstile token (`asius-turnstile-token`). Limited to 5 per IP per hour and a daily global quota. Errors `verification_required` and `verification_failed`. |
| `GET`, `PUT /v1/devices/{address}/storage` | Read or set the storage server of a device. `PUT` needs a device signature. |
| `POST /v1/turn/credentials` | Issue short-lived TURN credentials for live video. Needs a registered device signature and counts toward the daily quota. |
| `GET /v1/gnss/ubx-mga-gps-eph` | Current GPS ephemerides as 76-byte UBX-MGA-GPS-EPH messages (`application/vnd.u-blox.ubx`), from public [BKG](https://igs.bkg.bund.de/) data. Needs no signature. |
| `GET /v1/nav/locate` | Coarse network position (about 1 km). Needs no signature. |
| `GET /v1/nav/search`, `/v1/nav/places/{id}`, `/v1/nav/directions`, `/v1/nav/tiles/{z}/{x}/{y}.pbf` | Authenticated Asius navigation search, routing, and street vector tiles. Needs a registered device signature and counts toward daily quotas. |
| `GET /.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server` | OAuth 2.1 metadata for remote MCP clients (CIMD and DCR supported). |
| `POST /oauth/register`, `GET /oauth/authorize`, `POST /oauth/token` | OAuth 2.1 authorization bridge redirecting to `app.asius.ai/authorize`. Issues self-contained Bearer tokens carrying the agent's own 64-byte Asius seed. |
| `POST /mcp` (`GET /mcp` for browser instructions) | Streamable HTTP MCP endpoint for authorized AI agents (device state, settings/params, files, structured shell commands, routes, and Cap'n Proto log/CAN parsing). Regular browsers opening `GET /mcp` with `Accept: text/html` receive a setup guide. |

### Storage

Requests to `/v1/{address}/...` need an `Authorization: Asius ...` signature from the device or an authorized app, except reads and download presigns for published recordings. `{address}` is the device address. Errors use `{error: {code, message}}` with `x-request-id`.

| Path | Purpose |
| --- | --- |
| `GET /health`, `GET /openapi.json`, `GET /v1/config` | Service status, OpenAPI 3.1 schema, and public sharing keys. |
| `GET`, `PUT /v1/{address}/access` | Read or change which apps can read the recordings. |
| `GET /v1/{address}/storage` | Usage, quota, retention, and preserved recordings. |
| `POST /v1/{address}/uploads/presign`, `POST /v1/{address}/uploads/complete` | Reserve space and get upload URLs, then confirm the upload. |
| `POST /v1/{address}/downloads/presign` | Get signed download URLs (one or many files). Works without a signature for published recordings. |
| `GET /v1/{address}/recordings`, `GET /v1/{address}/recordings/{recording}/files` | List recordings and their files. Listing files works without a signature for published recordings. |
| `GET`, `PUT`, `DELETE /v1/{address}/recordings/{recording}` | Read, write, or delete a recording summary. Only the device writes it. Authorized apps can delete it. `GET` works without a signature for published recordings. |
| `PUT /v1/{address}/recordings/{recording}/preservation` | Keep a recording past the retention period. |
| `GET`, `PUT /v1/{address}/recordings/{recording}/publication` | Read or change the public sharing state of a recording. |

An operator can block uploads from an owner or give it a custom quota. The policy is in `<owner>/usage.json`.
A blocked owner gets HTTP 403 for every write that needs more space. Stored recordings, downloads, public links, and deletion keep working.
The hosted Worker serves the operator API only on its `StorageAdmin` entrypoint, which only a service binding reaches.
The self-hosted server enforces the same policy and has no operator API.

## Quick start

Install [Bun](https://bun.sh) 1.4.4, then run these commands from the repository root.

```sh
bun install --frozen-lockfile
bun run check   # type check
bun test        # unit tests
```

| Command | Result |
| --- | --- |
| `bun run dev:api` | Starts the API on `http://localhost:8787` with Wrangler. |
| `bun run dev:storage` | Starts storage on `http://localhost:8081`. It stores files in `.storage/` and admits devices registered with `api.asius.ai`. |
| `bun run check:api`, `bun run check:storage` | Builds each Worker without deploying it. |
| `bun scripts/smoke.ts [origin]` | Checks a running API. The default origin is `https://api.asius.ai`. |

The API starts without provider secrets. TURN, navigation, and new device registrations need them. See [API configuration](#api-1).

## Self-hosted storage

Run your own storage server to keep recordings on your disk or in your S3 bucket.
The [self-hosting guide](storage/selfhost/README.md) covers installation, Cloudflare Tunnel, and the device and app settings.

```sh
sudo storage/selfhost/install.sh --tunnel storage.example.com
```

## Configuration

The repository contains no secrets. Wrangler files contain only public identifiers.

### API

The [API Wrangler file](api/wrangler.jsonc) sets these values for production.

| Variable | Kind | Purpose |
| --- | --- | --- |
| `CLOUDFLARE_TURN_KEY` | Secret | Signs TURN credential requests. |
| `MAPBOX_API_TOKEN` | Secret | Authenticates navigation and map requests. |
| `TURNSTILE_SECRET_KEY` | Secret | Checks registration Turnstile tokens with siteverify. Without it, registration fails closed. |
| `CLOUDFLARE_TURN_KEY_ID` | Public | Identifies the TURN key. |
| `TURNSTILE_SITE_KEY` | Public | Turnstile widget of the verification frame. |
| `TURNSTILE_HOSTNAMES` | Public | Comma-separated hostnames that siteverify must report (`api.asius.ai`). |
| `TURN_CREDENTIAL_TTL_SECONDS` | Public | TURN credential lifetime in seconds. |

Production reads secrets from Cloudflare Secrets Store. For local development, create each secret once. Wrangler prompts for the value.

```sh
bun x --no-install wrangler secrets-store secret create <store-id> --name <secret-name> --scopes workers --config api/wrangler.jsonc
```

To override public values locally, copy [`api/.dev.vars.example`](api/.dev.vars.example) to `api/.dev.vars`.

### Storage

| Variable | Purpose |
| --- | --- |
| `STORAGE_BACKEND`, `STORAGE_DIR` | `local` or `s3`. For `local`, the recording folder. |
| `STORAGE_S3_ENDPOINT`, `STORAGE_S3_BUCKET`, `STORAGE_S3_REGION` | S3-compatible service, bucket, and signing region. |
| `STORAGE_S3_ACCESS_KEY_ID`, `STORAGE_S3_SECRET_ACCESS_KEY` | S3 credentials. Secrets. |
| `STORAGE_S3_FORCE_PATH_STYLE` | Set to `1` for path-style bucket addresses. |
| `STORAGE_DEVICES`, `REGISTRATION_ORIGIN` | Permitted device addresses, or `registered`, and the registry to check. Self-hosted only. |
| `STORAGE_PUBLIC_URL`, `STORAGE_HOST`, `STORAGE_PORT` | Public https URL and listen address. Self-hosted only. |
| `STORAGE_QUOTA_GB`, `STORAGE_RETENTION_DAYS` | Per-device quota and retention period. Self-hosted only. |
| `STORAGE_PUBLIC_BASE_URL` | Public URL of the hosted Worker. |
| `STORAGE_CORS_ORIGIN` | Allowed browser origin. |
| `STORAGE_SHARING_PUBLIC_KEY`, `STORAGE_SHARING_STORAGE_PUBLIC_KEY` | Public keys that clients use to share recordings. |
| `NODE_ENV` | Bun runtime mode. |

[`storage.env.example`](storage/selfhost/storage.env.example) lists the self-hosted defaults.
The hosted Worker uses [`storage/wrangler.jsonc`](storage/wrangler.jsonc) and reads S3 credentials from Secrets Store.

## Repository layout

```text
auth/              Shared identity, signatures, encryption, and registration checks
api/src/           API Worker: relay, registration, storage pointers, TURN, navigation
api/test/          Relay and registration tests
storage/src/       Storage request handler, S3 and local disk drivers, Worker and Bun entry points
storage/selfhost/  Installer, systemd units, and settings example for self-hosted storage
scripts/           Production deployment and smoke checks
```

## Deployment

Asius deploys `master` through Cloudflare Workers Builds. `bun run deploy` deploys the API, then storage, then runs [the smoke checks](scripts/smoke.ts).
The Wrangler files target Asius domains and resources. To deploy your own copy, change the Worker names, routes, account, Secrets Store ID, and storage bucket.

The deployment script reads these variables:

| Variable | Purpose |
| --- | --- |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API credential. Secret. |
| `ASIUS_BUILD_WORKER_TAG` | Worker whose build queue the script checks. |
| `WORKERS_CI_BUILD_UUID`, `WORKERS_CI_BRANCH`, `WORKERS_CI_COMMIT_SHA` | Cloudflare build, branch, and revision. Set by Workers Builds. |
| `WRANGLER_CI_MATCH_TAG`, `WRANGLER_CI_OVERRIDE_NAME` | Set by the script for each Worker during CI. |

## Contributing

Run `bun run check` and `bun test` before you open a pull request.
Dependencies use exact versions and a frozen lockfile. Bun installs only releases older than three days.

## License

[MIT](LICENSE)
