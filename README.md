# Asius API

Backend services for [Asius](https://asius.ai) openpilot devices and the [Asius app](https://app.asius.ai).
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
- **Registration.** A device registers once through a Turnstile challenge. Unregistered devices cannot use the relay or storage.
- **Recordings.** Devices encrypt recordings before upload by default. Storage holds ciphertext and enforces quotas, retention, sharing, and public links.
- **Bring your own storage.** A device can upload to a server that you operate. The API tells route viewers where each device stores its routes.

## Endpoints

### API

| Path | Purpose |
| --- | --- |
| `GET /health` | Service status. |
| `GET /v1/room/<room>/<identity>` | WebSocket relay room. The room is the device address. Peers sign a challenge to join. |
| `GET /v1/handoff/<room>/<identity>` | Short-lived WebSocket room for pairing a new app. |
| `GET /v1/registration/config` | Registration terms and Turnstile status. |
| `GET /v1/registration/<address>` | Registration state of a device. |
| `POST /v1/registration` | Register a device with a signed request and a Turnstile token. |
| `GET`, `PUT /v1/devices/<address>/storage` | Read or set the storage server of a device. `PUT` needs a device signature. |
| `POST /v1/turn/credentials` | Issue short-lived TURN credentials for live video. |
| `GET /v1/gnss/orbits` | Current GPS orbits as u-blox messages, from public [BKG](https://igs.bkg.bund.de/) data. Needs no signature. |
| `ANY /v1/nav/...` | Authenticated proxy for Mapbox directions, search, and map tiles. |

### Storage

All `/v1/<owner>/...` requests need a signature from the device or an authorized app. `<owner>` is the device address.

| Path | Purpose |
| --- | --- |
| `GET /health`, `GET /v1/config` | Service status and public sharing keys. |
| `GET`, `PUT /v1/<owner>/access` | Read or change which apps can read the recordings. |
| `GET /v1/<owner>/storage` | Usage, quota, retention, and preserved routes. |
| `POST /v1/<owner>/uploads`, `POST /v1/<owner>/uploads/complete` | Reserve space and get upload URLs, then confirm the upload. |
| `POST /v1/<owner>/downloads`, `POST /v1/<owner>/downloads/batch` | Get signed download URLs. |
| `GET /v1/<owner>/routes`, `GET /v1/<owner>/routes/<route>/files` | List routes and their files. |
| `GET`, `PUT`, `DELETE /v1/<owner>/routes/<route>` | Read, write, or delete a route summary. Only the device writes it. Device owners can delete it. |
| `PUT /v1/<owner>/routes/<route>/preservation` | Keep a route past the retention period. |
| `GET`, `PUT /v1/<owner>/routes/<route>/public` | Read or change the public link of a route. |
| `GET /v1/published/<owner>/<route>` | Read a public route. Needs no signature. |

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

The API starts without provider secrets. Registration, TURN, and navigation need them. See [API configuration](#api-1).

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
| `TURNSTILE_SECRET_KEY` | Secret | Verifies registration challenges. |
| `CLOUDFLARE_TURN_KEY_ID` | Public | Identifies the TURN key. |
| `TURN_CREDENTIAL_TTL_SECONDS` | Public | TURN credential lifetime in seconds. |
| `TURNSTILE_SITE_KEY` | Public | Site key for the registration widget. |
| `TURNSTILE_HOSTNAMES` | Public | Comma-separated hostnames accepted during verification. |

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
