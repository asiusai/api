# Self-hosted Asius storage

This server stores your device's routes on a local disk. It runs the same request handler as `storage.asius.ai`.
Use it to keep your own recordings, for example for debugging. All settings are environment variables.

## Requirements

- Linux with systemd, [Bun](https://bun.sh) 1.4.4 and a checkout of this repository.
- An https URL for the server. The device and app accept only https storage URLs.
  [Cloudflare Tunnel](#cloudflare-tunnel) gives one without opening ports. A TLS reverse proxy also works.
- The DongleId of each permitted device. It is the first path part of the device's app URL, `app.asius.ai/<DongleId>/`.
  On the device, `cat /data/params/d/DongleId` also shows it.

## Install

From the repository root:

```sh
sudo storage/selfhost/install.sh --tunnel storage.example.com
```

Omit `--tunnel` when another proxy provides https. The script:

1. Installs dependencies with `bun install --frozen-lockfile`.
2. Creates `/etc/asius/storage.env` from [`storage.env.example`](storage.env.example) when it does not exist.
3. Installs the `asius-storage` systemd service. It runs as the account that called `sudo`.
4. With `--tunnel`, creates the `asius-storage` tunnel, its DNS record and the `asius-storage-tunnel` service.

Set `STORAGE_DEVICES` in `/etc/asius/storage.env`, then start the services:

```sh
sudo systemctl enable --now asius-storage
# With --tunnel:
sudo systemctl enable --now asius-storage-tunnel
```

Run the script again after you update the checkout. It keeps the existing settings file.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `STORAGE_DEVICES` | Required | Permitted DongleIds, separated by commas or spaces. `registered` admits all devices registered with the Asius API. |
| `STORAGE_PUBLIC_URL` | Request origin | Public https URL. Upload and download links use it. |
| `STORAGE_DIR` | `/var/lib/asius-storage` | Recording folder. Each device uses `<DongleId>/` below it. |
| `STORAGE_HOST`, `STORAGE_PORT` | `127.0.0.1`, `8081` | Listen address. |
| `STORAGE_QUOTA_GB` | `20` | Limit per device, in decimal GB. |
| `STORAGE_RETENTION_DAYS` | `30` | Age at which unpreserved routes expire. Preserved routes stay. |
| `STORAGE_CORS_ORIGIN` | `*` | Permits web and native app origins. Private requests still require signed authorization. |
| `STORAGE_BACKEND` | `local` | `s3` uses an S3 bucket instead of `STORAGE_DIR`. Set the `STORAGE_S3_*` variables in the example file. |
| `REGISTRATION_ORIGIN` | `https://api.asius.ai` | Registry checked when `STORAGE_DEVICES=registered`. An explicit DongleId list needs no registry lookup. |

Restart after changes: `sudo systemctl restart asius-storage`.
The server runs retention and usage reconciliation every hour.
For a custom `STORAGE_DIR`, create the folder and give the service account write permission before starting.
The table uses systemd defaults. Direct Bun startup defaults to `.storage`.

## Connect the device and app

1. In the app, open device setup and choose custom servers. Keep the API URL `https://api.asius.ai`.
2. Set the storage URL to your `STORAGE_PUBLIC_URL`. The app sends it to the device as `StorageHost`.
3. Keep storage enabled in App settings. Private and public routes resolve the device's storage URL through the API.

The device keeps using the Asius API for the relay, navigation and Live. It must still be registered with Asius services.
Recordings stay encrypted unless you turn off encryption on the device.
Set the boolean openpilot parameter `StorageEncryption` to `false` through the app parameter editor to upload readable routes.
The default is `true`. Each route keeps its mode from the first summary upload.
Plain logs keep their device filenames and bytes. Plain videos use seekable MP4 with a device-signed integrity index.
Authentication and sharing permissions apply in both modes. This setting does not make a route public.
Public route links on `app.asius.ai` find your server automatically. The device publishes its storage URL to the Asius API.

## Cloudflare Tunnel

The tunnel forwards `https://<hostname>` to the local server. Range requests work, so video seeking works.
The Cloudflare Free and Pro plans limit request bodies to 100 MB. Larger segment uploads fail through the tunnel.
Typical one-minute segments are smaller. The server rejects files above 128 MiB in any case.
The first `--tunnel` run opens a browser to authorize the Cloudflare zone of the hostname.
The tunnel files are `/etc/asius/cloudflared.yml` and `/etc/asius/<tunnel-id>.json`.

## Check the server

```sh
systemctl status asius-storage
curl https://storage.example.com/v1/config
journalctl -u asius-storage -f
```

`/v1/config` returns JSON. Requests for private data without a device or app signature return HTTP 401.
