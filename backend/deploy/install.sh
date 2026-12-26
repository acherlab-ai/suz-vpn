#!/usr/bin/env bash
# SUZ VPN backend installer for a self-managed Debian/Ubuntu VPS.
#
# Run as root from the directory that contains the published self-contained binary
# "suz-vpn-backend":
#   sudo SUZ_ENDPOINT=vpn.example.com:51820 ./install.sh
#
# Optional environment variables:
#   SUZ_ENDPOINT          Public host:port clients connect to for WireGuard (default: <primary-ip>:51820)
#   SUZ_WAN_INTERFACE     Public WAN interface (default: detected from the IPv4 default route)
#   WG_INTERFACE          WireGuard interface name (default: wg0)
#   SUZ_EXIT_IPS          Comma-separated public IPv4 egress addresses routed to this VPS.
#                         Default: the primary WAN IPv4 address. Add provider-routed secondary
#                         IPv4 addresses to enable "Doi IP" (IP rotation).
#   SUZ_API_TOKEN         Optional API token override (default: generated with openssl rand -hex 32)
#   SUZ_MAX_ACTIVE_SESSIONS  Maximum concurrent sessions (default: 32)
#
# The script is idempotent for the service install. It never prints tokens or private keys,
# never reboots the host, and leaves an existing /etc/suz-vpn/backend.env untouched.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY_SRC="${BACKEND_BINARY:-$SCRIPT_DIR/suz-vpn-backend}"

WG_IFACE="${WG_INTERFACE:-wg0}"
WG_LISTEN_PORT="${WG_LISTEN_PORT:-51820}"
TUNNEL_SUBNET="${SUZ_TUNNEL_SUBNET:-10.66.0.0/24}"
DATA_DIR="/var/lib/suz-vpn"
CONFIG_DIR="/etc/suz-vpn"
ENV_FILE="$CONFIG_DIR/backend.env"
INSTALL_DIR="/opt/suz-vpn/backend"
API_UNIT="/etc/systemd/system/suz-vpn-api.service"
EXIT_SCRIPT="/usr/local/sbin/suz-vpn-exit-ips.sh"
EXIT_UNIT="/etc/systemd/system/suz-vpn-exit-ips.service"

log() { printf '[suz-vpn-install] %s\n' "$*"; }
fail() { printf '[suz-vpn-install] ERROR: %s\n' "$*" >&2; exit 1; }

is_ipv4() {
  [[ "$1" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]] || return 1
  local IFS='.'
  local -a octets=($1)
  for o in "${octets[@]}"; do
    (( 10#$o >= 0 && 10#$o <= 255 )) || return 1
  done
  return 0
}

[[ "$(id -u)" -eq 0 ]] || fail "This installer must run as root."
[[ "$(uname -s)" == "Linux" ]] || fail "This installer targets Linux."
command -v systemctl >/dev/null 2>&1 || fail "systemd is required."
command -v apt-get >/dev/null 2>&1 || fail "This installer supports Debian/Ubuntu (apt-get) hosts."
[[ -f "$BINARY_SRC" ]] || fail "Backend binary not found at $BINARY_SRC. Publish it with 'dotnet publish backend/SuzVpn.Backend -r linux-x64 -c Release' and copy it next to install.sh."

if [[ "$WG_IFACE" == "lo" || ! "$WG_IFACE" =~ ^[a-zA-Z0-9_.-]{1,15}$ ]]; then
  fail "WG_INTERFACE must be a valid WireGuard interface name."
fi

log "Installing packages (wireguard-tools, nftables, iproute2, curl, openssl, ca-certificates)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq wireguard-tools nftables iproute2 curl openssl ca-certificates >/dev/null

WAN_IFACE="${SUZ_WAN_INTERFACE:-}"
if [[ -z "$WAN_IFACE" ]]; then
  WAN_IFACE="$(ip -4 route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") {print $(i + 1); exit}}')"
fi
[[ -n "$WAN_IFACE" ]] || fail "Could not detect the WAN interface. Set SUZ_WAN_INTERFACE explicitly."
[[ "$WAN_IFACE" != "lo" ]] || fail "WAN interface cannot be loopback."
ip link show dev "$WAN_IFACE" >/dev/null 2>&1 || fail "WAN interface '$WAN_IFACE' does not exist."

PRIMARY_IP="$(ip -4 -o addr show dev "$WAN_IFACE" scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)"
[[ -n "$PRIMARY_IP" ]] || fail "No global IPv4 address found on $WAN_IFACE."

if [[ -z "${SUZ_EXIT_IPS:-}" ]]; then
  SUZ_EXIT_IPS="$PRIMARY_IP"
fi
IFS=',' read -r -a EXIT_IPS_RAW <<< "$SUZ_EXIT_IPS"
EXIT_IPS=()
for raw in "${EXIT_IPS_RAW[@]}"; do
  ip="$(printf '%s' "$raw" | tr -d '[:space:]')"
  [[ -n "$ip" ]] || continue
  is_ipv4 "$ip" || fail "SUZ_EXIT_IPS contains an invalid IPv4 address: '$raw'."
  # Normalize leading zeros rejected by the backend parser when needed.
  if [[ ! " ${EXIT_IPS[*]:-} " =~ " $ip " ]]; then
    EXIT_IPS+=("$ip")
  fi
done
(( ${#EXIT_IPS[@]} >= 1 )) || fail "SUZ_EXIT_IPS must contain at least one IPv4 address."

# The primary address must always be part of the SNAT pool.
if [[ ! " ${EXIT_IPS[*]} " =~ " $PRIMARY_IP " ]]; then
  EXIT_IPS=("$PRIMARY_IP" "${EXIT_IPS[@]}")
fi
EXIT_IPS_CSV="$(IFS=','; printf '%s' "${EXIT_IPS[*]}")"

if [[ -z "${SUZ_ENDPOINT:-}" ]]; then
  SUZ_ENDPOINT="${PRIMARY_IP}:${WG_LISTEN_PORT}"
fi
if [[ "$SUZ_ENDPOINT" != *:* ]]; then
  fail "SUZ_ENDPOINT must be host:port (for example vpn.example.com:51820)."
fi
ENDPOINT_PORT="${SUZ_ENDPOINT##*:}"
[[ "$ENDPOINT_PORT" =~ ^[0-9]{1,5}$ ]] && (( 10#$ENDPOINT_PORT >= 1 && 10#$ENDPOINT_PORT <= 65535 )) \
  || fail "SUZ_ENDPOINT has an invalid port."
WG_LISTEN_PORT="$ENDPOINT_PORT"

# --- sysctl: IPv4 forwarding (no reboot) ---
log "Enabling IPv4 forwarding..."
cat > /etc/sysctl.d/99-suz-vpn.conf <<'EOF'
# SUZ VPN: forward client packets between the WireGuard interface and the WAN interface.
net.ipv4.ip_forward=1
EOF
sysctl -q -p /etc/sysctl.d/99-suz-vpn.conf

# --- extra exit IPv4 addresses (provider-routed secondary IPs) ---
EXTRA_IPS=()
for ip in "${EXIT_IPS[@]}"; do
  if [[ "$ip" != "$PRIMARY_IP" ]]; then
    EXTRA_IPS+=("$ip")
  fi
done

if (( ${#EXTRA_IPS[@]} > 0 )); then
  log "Configuring ${#EXTRA_IPS[@]} secondary exit IPv4 address(es) on $WAN_IFACE..."
  {
    echo '#!/usr/bin/env bash'
    echo '# Generated by the SUZ VPN installer. Re-applies secondary exit IPv4 addresses on boot.'
    echo 'set -euo pipefail'
    for ip in "${EXTRA_IPS[@]}"; do
      printf 'ip addr replace %s/32 dev %s\n' "$ip" "$WAN_IFACE"
    done
  } > "$EXIT_SCRIPT"
  chmod 755 "$EXIT_SCRIPT"
  cat > "$EXIT_UNIT" <<EOF
[Unit]
Description=SUZ VPN secondary exit IPv4 addresses
After=network-online.target
Wants=network-online.target
Before=wg-quick@${WG_IFACE}.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=${EXIT_SCRIPT}

[Install]
WantedBy=multi-user.target
EOF
  if ! "$EXIT_SCRIPT"; then
    log "WARNING: could not add secondary exit IPv4 address(es). Check that your provider routes them to this VPS."
  fi
  systemctl daemon-reload
  systemctl enable suz-vpn-exit-ips.service >/dev/null
else
  # Use only the primary address. Remove a previously installed secondary-address helper.
  systemctl disable suz-vpn-exit-ips.service >/dev/null 2>&1 || true
  rm -f "$EXIT_UNIT" "$EXIT_SCRIPT"
  systemctl daemon-reload
fi
log "Exit IPv4 pool: $EXIT_IPS_CSV"

# --- WireGuard interface (wg-quick owns the interface; the API manages peers with 'wg set') ---
WG_DIR="/etc/wireguard"
WG_CONF="$WG_DIR/${WG_IFACE}.conf"
install -d -m 700 "$WG_DIR"
if [[ ! -f "$WG_CONF" ]]; then
  log "Creating WireGuard interface $WG_IFACE (listen port $WG_LISTEN_PORT)..."
  SERVER_PRIVATE_KEY="$(wg genkey)"
  SERVER_ADDRESS="10.66.0.1/24"
  if [[ "$TUNNEL_SUBNET" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.[0-9]+/([0-9]{1,2})$ ]]; then
    SUBNET_PREFIX="${BASH_REMATCH[2]}"
    if (( 10#$SUBNET_PREFIX >= 16 && 10#$SUBNET_PREFIX <= 29 )); then
      SERVER_ADDRESS="${BASH_REMATCH[1]}.1/${SUBNET_PREFIX}"
    fi
  fi
  umask 077
  cat > "$WG_CONF" <<EOF
# Managed by install.sh. Peers are added and removed by the SUZ VPN Session API via 'wg set'.
[Interface]
Address = ${SERVER_ADDRESS}
ListenPort = ${WG_LISTEN_PORT}
PrivateKey = ${SERVER_PRIVATE_KEY}
MTU = 1420
EOF
  unset SERVER_PRIVATE_KEY
fi
chmod 600 "$WG_CONF"

systemctl enable "wg-quick@${WG_IFACE}.service" >/dev/null
if systemctl is-active --quiet "wg-quick@${WG_IFACE}.service"; then
  systemctl restart "wg-quick@${WG_IFACE}.service"
else
  systemctl start "wg-quick@${WG_IFACE}.service"
fi
wg show "$WG_IFACE" public-key >/dev/null

# --- backend binary + environment ---
log "Installing backend binary to $INSTALL_DIR..."
install -d -m 755 "$INSTALL_DIR"
install -m 755 "$BINARY_SRC" "$INSTALL_DIR/suz-vpn-backend"
install -d -m 700 "$CONFIG_DIR" "$DATA_DIR"

if [[ ! -f "$ENV_FILE" ]]; then
  log "Writing $ENV_FILE (new API token generated; it is not printed)..."
  if [[ -n "${SUZ_API_TOKEN:-}" ]]; then
    API_TOKEN="$SUZ_API_TOKEN"
    [[ ${#API_TOKEN} -ge 24 ]] || fail "SUZ_API_TOKEN must be at least 24 characters."
  else
    API_TOKEN="$(openssl rand -hex 32)"
  fi
  MAX_ACTIVE="${SUZ_MAX_ACTIVE_SESSIONS:-32}"
  umask 077
  cat > "$ENV_FILE" <<EOF
# Generated by install.sh. Owner root, mode 0600. Do not commit or paste this file anywhere.
SUZ_API_TOKEN=${API_TOKEN}
SUZ_ENDPOINT=${SUZ_ENDPOINT}
SUZ_LISTEN_URL=http://127.0.0.1:8787
SUZ_EXIT_IPS=${EXIT_IPS_CSV}
SUZ_WAN_INTERFACE=${WAN_IFACE}
SUZ_WG_INTERFACE=${WG_IFACE}
SUZ_TUNNEL_SUBNET=${TUNNEL_SUBNET}
SUZ_DNS=1.1.1.1,1.0.0.1
SUZ_DATA_DIR=${DATA_DIR}
SUZ_MAX_TTL_SECONDS=21600
SUZ_MAX_ACTIVE_SESSIONS=${MAX_ACTIVE}
SUZ_SWEEP_INTERVAL_SECONDS=5
SUZ_WG_DRIVER=linux
EOF
  unset API_TOKEN
else
  log "$ENV_FILE already exists; leaving it unchanged. Verify SUZ_WAN_INTERFACE, SUZ_EXIT_IPS and SUZ_ENDPOINT manually."
fi
chmod 600 "$ENV_FILE"

# --- systemd unit ---
log "Installing systemd unit $API_UNIT..."
sed "s/wg-quick@wg0.service/wg-quick@${WG_IFACE}.service/g" "$SCRIPT_DIR/suz-vpn-api.service" > "$API_UNIT"
chmod 644 "$API_UNIT"
systemctl daemon-reload
systemctl enable suz-vpn-api.service >/dev/null
systemctl restart suz-vpn-api.service

# Wait for the API health endpoint on loopback.
healthy=0
for _ in $(seq 1 20); do
  if curl -fsS --max-time 2 http://127.0.0.1:8787/healthz >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 0.5
done
if (( healthy == 0 )); then
  log "WARNING: health check failed. Inspect: journalctl -u suz-vpn-api.service -n 80 --no-pager"
  fail "SUZ VPN API did not become healthy."
fi
log "SUZ VPN API is healthy on 127.0.0.1:8787."

# --- host firewall (only if ufw is active) ---
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  log "ufw is active: allowing WireGuard, routed tunnel traffic and HTTPS (for Caddy)..."
  ufw allow "${WG_LISTEN_PORT}/udp" comment 'SUZ VPN WireGuard' >/dev/null
  ufw route allow in on "$WG_IFACE" out on "$WAN_IFACE" comment 'SUZ VPN forward' >/dev/null
  ufw route allow in on "$WAN_IFACE" out on "$WG_IFACE" comment 'SUZ VPN return' >/dev/null
  ufw allow 443/tcp comment 'SUZ VPN API (Caddy)' >/dev/null
  log "Make sure your SSH/management access is already allowed in ufw."
fi

cat <<EOF

SUZ VPN backend installation finished.
  API (loopback) : http://127.0.0.1:8787
  WireGuard      : ${WG_IFACE} on UDP ${WG_LISTEN_PORT} via ${WAN_IFACE}
  Endpoint       : ${SUZ_ENDPOINT}
  Exit IPv4 pool : ${EXIT_IPS_CSV}
  Environment    : ${ENV_FILE} (root-only; read the API token there: grep '^SUZ_API_TOKEN=' ${ENV_FILE})
  State          : ${DATA_DIR}/state.json (root-only)

Next steps:
  1. Publish the API over HTTPS (see backend/deploy/Caddyfile.example) or reach it through an SSH tunnel.
  2. Set the Backend URL in the SUZ VPN client to your HTTPS URL and store the API token in Settings.
  3. For "Doi IP", SUZ_EXIT_IPS needs at least two public IPv4 addresses that your provider actually
     routes to this VPS. A single address returns 409 no_alternate_exit and the client keeps the old tunnel.
EOF
