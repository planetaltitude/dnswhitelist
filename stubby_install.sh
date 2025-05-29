#!/bin/bash
set -e

# === Configuration File ===
CONFIG_FILE="./adguard_server"

if [[ ! -f "$CONFIG_FILE" ]]; then
    echo "[!] Config file '$CONFIG_FILE' not found."
    exit 1
fi

ADGUARD_HOST=$(<"$CONFIG_FILE" | tr -d '[:space:]')

if [[ -z "$ADGUARD_HOST" ]]; then
    echo "[!] No hostname found in '$CONFIG_FILE'"
    exit 1
fi

# === Config ===
STUBBY_CONF_DIR="/etc/stubby"
STUBBY_CONF_FILE="$STUBBY_CONF_DIR/stubby.yml"
STUBBY_PORT="5353"
STUBBY_LISTEN_IP="10.0.0.1"

# === Resolve AdGuard IP ===
ADGUARD_IP=$(getent ahosts "$ADGUARD_HOST" | grep -m1 STREAM | awk '{ print $1 }')

if [[ -z "$ADGUARD_IP" ]]; then
    echo "[!] Failed to resolve IP for $ADGUARD_HOST"
    exit 1
fi

echo "[*] Resolved $ADGUARD_HOST to $ADGUARD_IP"

# === Write Stubby config ===
sudo tee "$STUBBY_CONF_FILE" > /dev/null <<EOF
resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
tls_query_padding_blocksize: 128
edns_client_subnet_private: 1

listen_addresses:
  - ${STUBBY_LISTEN_IP}@${STUBBY_PORT}

upstream_recursive_servers:
  - address_data: ${ADGUARD_IP}
    tls_auth_name: "${ADGUARD_HOST}"
EOF

# === Restart Stubby ===
echo "[*] Restarting Stubby..."
sudo systemctl restart stubby
echo "[+] Stubby is now listening on ${STUBBY_LISTEN_IP}:${STUBBY_PORT}"
