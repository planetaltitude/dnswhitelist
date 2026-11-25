#!/bin/bash
set -e

# === Config ===
CONFIG_FILE="$(dirname "$0")/config.json"
ADGUARD_HOST=$(jq -r '.stubby_install.adguard_address' "$CONFIG_FILE")
STUBBY_CONF_DIR=$(jq -r '.stubby_install.stubby_conf_dir' "$CONFIG_FILE")
STUBBY_CONF_FILE="$STUBBY_CONF_DIR/stubby.yml"
STUBBY_PORT=$(jq -r '.stubby_install.stubby_port' "$CONFIG_FILE")
STUBBY_LISTEN_IP=$(jq -r '.stubby_install.stubby_listen_ip' "$CONFIG_FILE")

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
