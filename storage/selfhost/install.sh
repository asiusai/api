#!/usr/bin/env bash
# Install Asius self-hosted storage as a systemd service, with an optional Cloudflare Tunnel.
# Usage: sudo storage/selfhost/install.sh [--tunnel storage.example.com]
set -euo pipefail

tunnel_host=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --tunnel) tunnel_host="${2:?--tunnel needs a hostname}"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ $EUID -eq 0 ]] || { echo "Run with sudo." >&2; exit 1; }
user="${SUDO_USER:?Run with sudo from the account that owns the checkout}"
group="$(id -gn "$user")"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
api_dir="$(cd "$here/../.." && pwd)"
task_account_home="$(getent passwd "$user" | cut -d: -f6)"
bun="$(sudo -H -u "$user" bash -lc 'command -v bun' || true)"
[[ -x "$bun" ]] || bun="$task_account_home/.bun/bin/bun"
[[ -x "$bun" ]] || { echo "Install Bun for $user first: https://bun.sh" >&2; exit 1; }
cloudflared=""
if [[ -n "$tunnel_host" ]]; then
  [[ ${#tunnel_host} -le 253 && "$tunnel_host" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$ ]] || { echo "Invalid tunnel hostname" >&2; exit 2; }
  cloudflared="$(command -v cloudflared || true)"
  [[ -n "$cloudflared" ]] || { echo "Install cloudflared first: https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/" >&2; exit 1; }
fi

echo "Installing dependencies in $api_dir"
sudo -H -u "$user" "$bun" install --cwd "$api_dir" --frozen-lockfile

install -d -m 0755 /etc/asius
if [[ ! -f /etc/asius/storage.env ]]; then
  install -m 0640 -g "$group" "$here/storage.env.example" /etc/asius/storage.env
  echo "Created /etc/asius/storage.env"
fi

render() {
  python3 - "$1" "$user" "$api_dir" "$bun" "$cloudflared" <<'PY'
import pathlib, sys
template, user, api, bun, tunnel = sys.argv[1:]
def quote(value, executable=False):
    if any(c in value for c in '\n\r\0'):
        raise ValueError('Invalid service path')
    value = value.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%')
    return '"' + (value.replace('$', '$$') if executable else value) + '"'
text = pathlib.Path(template).read_text()
quote(api)  # Validate control characters; WorkingDirectory takes a literal unquoted path.
for token, value in {'USER': user, 'API_DIR': api.replace('%', '%%'), 'BUN': quote(bun, True), 'CLOUDFLARED': quote(tunnel, True)}.items():
    text = text.replace('@' + token + '@', value)
print(text, end='')
PY
}
render "$here/asius-storage.service" > /etc/systemd/system/asius-storage.service

if [[ -n "$tunnel_host" ]]; then
  as_user() { sudo -H -u "$user" "$cloudflared" "$@"; }
  # The first login opens a browser to authorize one Cloudflare zone.
  [[ -f "$task_account_home/.cloudflared/cert.pem" ]] || as_user tunnel login
  name="asius-storage"
  as_user tunnel info "$name" >/dev/null 2>&1 || as_user tunnel create "$name"
  id="$(as_user tunnel list --name "$name" --output json | python3 -c 'import json, sys; print(json.load(sys.stdin)[0]["id"])')"
  as_user tunnel route dns "$name" "$tunnel_host"
  install -m 0640 -g "$group" "$task_account_home/.cloudflared/$id.json" "/etc/asius/$id.json"
  port="$(sed -n 's/^STORAGE_PORT=//p' /etc/asius/storage.env)"
  port="${port:-8081}"
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && ((10#$port > 0 && 10#$port <= 65535)) || { echo "Invalid STORAGE_PORT" >&2; exit 2; }
  cat > /etc/asius/cloudflared.yml <<YAML
tunnel: $id
credentials-file: /etc/asius/$id.json
ingress:
  - hostname: $tunnel_host
    service: http://127.0.0.1:$port
  - service: http_status:404
YAML
  chgrp "$group" /etc/asius/cloudflared.yml
  if ! grep -q '^STORAGE_PUBLIC_URL=https' /etc/asius/storage.env; then
    sed -i "s|^STORAGE_PUBLIC_URL=.*|STORAGE_PUBLIC_URL=https://$tunnel_host|" /etc/asius/storage.env
  fi
  render "$here/asius-storage-tunnel.service" > /etc/systemd/system/asius-storage-tunnel.service
fi

systemctl daemon-reload
if ! grep -qE '^STORAGE_DEVICES=.+' /etc/asius/storage.env; then
  echo "Set STORAGE_DEVICES in /etc/asius/storage.env, then run:"
  echo "  sudo systemctl enable --now asius-storage${tunnel_host:+ asius-storage-tunnel}"
  exit 0
fi
systemctl enable --now asius-storage
systemctl restart asius-storage
if [[ -n "$tunnel_host" ]]; then
  systemctl enable asius-storage-tunnel
  systemctl restart asius-storage-tunnel
fi
echo "Asius storage is running. Check it with: systemctl status asius-storage"
