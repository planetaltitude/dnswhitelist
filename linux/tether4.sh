#!/bin/bash
set -e

# ========== CONFIGURABLE ==========
SSID="${1:-SecureHotspot}"
PASSPHRASE="${2:-strongpassword123}"
INTERNET_IF="enx421705315841" # pen phone
INTERNET_IF="enxb21107b94c83" # tether phone
INTERNET_IF="enxdecaad9b72dc" # eel phone 
INTERNET_IF="enx5a4384c3e138" # eel phone
INTERNET_IF="enxe67280c1e052" # eel phone (restart)
WIFI_IF="wlo1"
WIFI_IP="192.168.45.1"
WIFI_SUBNET="192.168.45.0/24"
DNS_V4="8.8.8.8"
DNS_V6="2a10:50c0:c000::9b75:3b91"
#TETHER_DNS_V4="45.156.136.227"
#TETHER_DNS_V6="2a10:50c0:c000::1cbd:46ce"
#DOT_SERVER="3b5665a4.d.adguard-dns.com"
DOT_SERVER="2811affb.d.adguard-dns.com"
# ==================================

echo "[*] Stopping systemd-resolved stub listener..."
systemctl stop systemd-resolved
rm -f /run/systemd/resolve/stub-resolv.conf

# Optional: Override /etc/resolv.conf if needed
echo "nameserver $DNS_V4" > /etc/resolv.conf
echo "nameserver $DNS_V6" >> /etc/resolv.conf

sudo tee /etc/stubby/stubby.yml > /dev/null <<EOF
resolution_type: GETDNS_RESOLUTION_STUB
dns_transport_list:
  - GETDNS_TRANSPORT_TLS
tls_authentication: GETDNS_AUTHENTICATION_REQUIRED
tls_query_padding_blocksize: 128
edns_client_subnet_private: 1

upstream_recursive_servers:
  - address_data: 94.140.14.49
    tls_auth_name: "2811affb.d.adguard-dns.com"

listen_addresses:
  - 127.0.0.1@5353
EOF

# bring up the encrypted resolver.
systemctl restart stubby

echo "[*] Configuring Wi-Fi interface $WIFI_IF with static IP..."
ip link set "$WIFI_IF" down
ip addr flush dev "$WIFI_IF"
ip addr add "$WIFI_IP/24" dev "$WIFI_IF"
ip link set "$WIFI_IF" up

echo "[*] Writing hostapd.conf..."
cat > /etc/hostapd/hostapd.conf <<EOF
interface=$WIFI_IF
driver=nl80211
ssid=$SSID
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=SAE WPA-PSK
rsn_pairwise=CCMP
ieee80211w=1
sae_pwe=2
auth_algs=1
wpa_passphrase=$PASSPHRASE
EOF

echo "[*] Configuring dnsmasq for tethering on $WIFI_IF..."
cat > /etc/dnsmasq.d/tethering.conf <<EOF
interface=$WIFI_IF
bind-interfaces
domain-needed
bogus-priv
dhcp-range=192.168.45.10,192.168.45.50,12h
server=127.0.0.1#5353
EOF

echo "[*] Restarting dnsmasq..."
systemctl restart dnsmasq

echo "[*] Enabling IPv4 forwarding..."
sysctl -w net.ipv4.ip_forward=1

echo "[*] Configuring iptables rules..."
iptables -t nat -F
iptables -F

## NAT for internet sharing
iptables -t nat -A POSTROUTING -o "$INTERNET_IF" -j MASQUERADE

# log everything
#iptables -A INPUT -j LOG --log-prefix "iptables input:" 
#iptables -A FORWARD -j LOG --log-prefix "iptables forward:" 

## Allow DNS traffic to tethering gateway
iptables -A INPUT -i "$WIFI_IF" -p udp --dport 53 -d "$WIFI_IP" -j ACCEPT
iptables -A INPUT -i "$WIFI_IF" -p tcp --dport 53 -d "$WIFI_IP" -j ACCEPT

## Allow DNS over HTTPS requests to the tethering gateway
iptables -A INPUT -i "$WIFI_IF" -s "$WIFI_IP" -p tcp --dport 853 -j ACCEPT
iptables -A INPUT -i "$WIFI_IF" -s "$WIFI_IP" -p udp --dport 853 -j ACCEPT

# Allow DHCP traffic to and from the gateway
iptables -A INPUT -p udp --dport 67:68 -d 255.255.255.255 -j ACCEPT

# Allow DNS server replies from Adguard server
iptables -A INPUT -s 94.140.14.49 -j ACCEPT
iptables -A OUTPUT -d 94.140.14.49 -j ACCEPT

# Allow mDNS protocol within the local network
iptables -A OUTPUT -d 224.0.0.251 -o wlo1 -p udp --sport 5353 -j ACCEPT
iptables -A INPUT -d 224.0.0.251 -i wlo1 -p udp --sport 5353 -j ACCEPT

# Allow loopback traffic
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

# allow LAN multicast groups
iptables -A INPUT -i "$WIFI_IF" -p 2 -j ACCEPT   # proto 2 = IGMP

# Allow DNS replies on wlo (including those that may have broken connection tracking).
#iptables -A OUTPUT -o wlo1 -p udp --sport 53 -d 192.168.45.0/24 -j ACCEPT
#iptables -A OUTPUT -o wlo1 -p tcp --sport 53 -d 192.168.45.0/24 -j ACCEPT
#iptables -A OUTPUT -o wlo1 -p udp --sport 853 -d 192.168.45.0/24 -j ACCEPT
#iptables -A OUTPUT -o wlo1 -p tcp --sport 853 -d 192.168.45.0/24 -j ACCEPT

# mark returned DNS (for delay)
#iptables -t mangle -A PREROUTING -p udp --sport 53 -d 192.168.45.0/24 -j MARK --set-mark 10

#iptables -A INPUT -i "$WIFI_IF" -p tcp --dport 853 -s "$WIFI_IP" -d "$WIFI_SUBNET" -j ACCEPT
#
# allow ICMP replies
iptables -A OUTPUT -p icmp -j ACCEPT

# Allow traffic forwarding
iptables -A FORWARD -i "$INTERNET_IF" -o "$WIFI_IF" -m state --state RELATED,ESTABLISHED -j ACCEPT
iptables -A FORWARD -i "$WIFI_IF" -o "$INTERNET_IF" -j ACCEPT

# Logging
iptables -N LOGGING
iptables -A INPUT -j LOGGING
iptables -A OUTPUT -j LOGGING
iptables -A LOGGING -m limit --limit 1/min -j LOG --log-prefix "IPTables-Dropped" --log-level 4

echo "[*] Starting hostapd..."
hostapd /etc/hostapd/hostapd.conf -B

echo "[+] WPA3 tethering is now active on SSID: $SSID with DoT upstream DNS"
