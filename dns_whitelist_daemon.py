#!/usr/bin/env python3

from scapy.all import sniff, DNSRR, DNSQR, IP, UDP
import subprocess
import ipaddress
import os
import datetime
from config_utils import load_script_config
from dns_cname_utils import extract_valid_ips

# === Configuration ===
cfg = load_script_config("dns_whitelist_daemon")

LAN_IFACE = cfg["LAN_IFACE"]                     # Where DNS responses arrive to clients
LAN_SUBNET_V4 = cfg["LAN_SUBNET_V4"]
WHITELIST_FILE = cfg["WHITELIST_FILE"]
MAIN_CHAIN = cfg["MAIN_CHAIN"]
WHITELIST_CHAIN = cfg["WHITELIST_CHAIN"]
LOG_PREFIX = cfg["LOG_PREFIX"]
LOG_FILE = cfg["LOG_FILE"]

def sanitize_log_message(msg, max_length=512):
    """Return a single-line, size-bounded log message."""
    text = str(msg)
    # Collapse all whitespace (including newlines) to a single space
    text = " ".join(text.split())
    if len(text) > max_length:
        text = text[: max_length - 3] + "..."
    return text


def log(msg):
    ts = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    safe_msg = sanitize_log_message(msg)
    line = f"{ts} {safe_msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

# === Runtime state ===
whitelist_domains = set()
dns_seen_v4 = set()

# === Load domains from file ===
def load_whitelist():
    global whitelist_domains
    if not os.path.isfile(WHITELIST_FILE):
        log(f"[!] Whitelist file not found: {WHITELIST_FILE}")
        return
    with open(WHITELIST_FILE, "r") as f:
        whitelist_domains = {line.strip().lower() for line in f if line.strip()}
    log(f"[*] Loaded {len(whitelist_domains)} whitelist domains")

# === Initialize iptables chains ===
def init_firewall():
    log("[*] Setting up iptables chains...")

    # Create WHITELIST chain if not exists
    subprocess.run(["sudo", "iptables", "-N", WHITELIST_CHAIN], stderr=subprocess.DEVNULL)
    
    # Flush and connect chains
    subprocess.run(["sudo", "iptables", "-F", WHITELIST_CHAIN])
    subprocess.run(["sudo", "iptables", "-F", MAIN_CHAIN])

    # Insert WHITELIST chain into FORWARD
    subprocess.run(["sudo", "iptables", "-A", MAIN_CHAIN, "-j", WHITELIST_CHAIN])

    # Allow DNS
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-s", LAN_SUBNET_V4, "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-d", LAN_SUBNET_V4, "-p", "udp", "--sport", "53", "-j", "ACCEPT"])

    # Allow established connections
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])

    # Logging
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-j", "LOG", "--log-prefix", LOG_PREFIX, "--log-level", "4"])

    # Drop everything else
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-j", "DROP"])

# === Insert bidirectional allow rules into WHITELIST chain ===
def allow_pair(client_ip, resolved_ip):
    if (client_ip, resolved_ip) in dns_seen_v4:
        return
    dns_seen_v4.add((client_ip, resolved_ip))

    try:
        # Insert client → resolved_ip (TCP 80/443)
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN, "1",
            "-s", client_ip, "-d", resolved_ip,
            "-p", "tcp", "-m", "multiport", "--dports", "80,443",
            "-j", "ACCEPT"
        ])
        # Insert resolved_ip → client (TCP sport 80/443)
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN, "2",
            "-s", resolved_ip, "-d", client_ip,
            "-p", "tcp", "-m", "multiport", "--sports", "80,443",
            "-j", "ACCEPT"
        ])
        log(f"[+] Rules inserted: {client_ip} ↔ {resolved_ip}")
    except Exception as e:
        log(f"[!] Error inserting iptables rules: {e}")

# === Handle DNS packets ===
def handle_dns(packet):
    if not (packet.haslayer(DNSRR) and packet.haslayer(DNSQR)):
        return
    if not (packet.haslayer(IP) and packet.haslayer(UDP)):
        log("[!] Skipped malformed packet (missing IP/UDP)")
        return

    ip_layer = packet.getlayer(IP)
    dns = packet.getlayer("DNS")

    if dns.qr != 1:
        return  # Only handle responses

    try:
        domain = dns.qd.qname.decode().rstrip('.').lower()
    except Exception as e:
        log(f"[!] Failed to decode domain: {e}")
        return

    if not any(domain == base or domain.endswith("." + base) for base in whitelist_domains):
        log(f"[-] Ignored domain: {domain}")
        return

    ips = extract_valid_ips(dns)
    if not ips:
        return

    client_ip = ip_layer.dst  # DNS reply target = client
    for resolved_ip in ips:
        log(f"[.] Matched {domain}: {client_ip} ↔ {resolved_ip}")
        allow_pair(str(client_ip), str(resolved_ip))

# === Main entry point ===
def main():
    load_whitelist()
    init_firewall()
    log(f"[*] Sniffing DNS responses on {LAN_IFACE}...")
    sniff(filter="udp port 53", iface=LAN_IFACE, store=0, prn=handle_dns)

if __name__ == "__main__":
    main()
