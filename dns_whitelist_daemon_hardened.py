#!/usr/bin/env python3

import os
import subprocess
import ipaddress
import resource
import datetime
from scapy.all import sniff, DNSRR, DNSQR, IP, UDP
from config_utils import load_script_config

# === Config ===
cfg = load_script_config("dns_whitelist_daemon_hardened")

LAN_IFACE = cfg["LAN_IFACE"]
LAN_SUBNET_V4 = cfg["LAN_SUBNET_V4"]
WHITELIST_FILE = cfg["WHITELIST_FILE"]
MAIN_CHAIN = cfg["MAIN_CHAIN"]
WHITELIST_CHAIN = cfg["WHITELIST_CHAIN"]
LOG_PREFIX = cfg["LOG_PREFIX"]
LOG_FILE = cfg["LOG_FILE"]
MAX_ENTRIES = cfg["MAX_ENTRIES"]

def log(msg):
    ts = datetime.datetime.now().strftime("%b %d %H:%M:%S")
    line = f"{ts} {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

dns_seen_v4 = set()
whitelist_domains = set()

# === Secure limits ===
def set_limits():
    # Prevent excessive memory use
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024 * 8))  # 256MB max
    # Limit open files
    resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))

# === Load domains ===
def load_whitelist():
    global whitelist_domains
    if not os.path.isfile(WHITELIST_FILE):
        log(f"[!] Whitelist file not found: {WHITELIST_FILE}")
        return
    with open(WHITELIST_FILE, "r") as f:
        whitelist_domains = {line.strip().lower() for line in f if line.strip()}
    log(f"[*] Loaded {len(whitelist_domains)} whitelist domains")

# === Init iptables ===
def init_firewall():
    log("[*] Setting up iptables chains...")
    subprocess.run(["sudo", "iptables", "-N", WHITELIST_CHAIN], stderr=subprocess.DEVNULL)
    subprocess.run(["sudo", "iptables", "-F", WHITELIST_CHAIN])
    subprocess.run(["sudo", "iptables", "-F", MAIN_CHAIN])
    subprocess.run(["sudo", "iptables", "-A", MAIN_CHAIN, "-j", WHITELIST_CHAIN])
    # only outgoing DNS allowed is gateway DNS
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-s", LAN_SUBNET_V4, "-d", LAN_SUBNET_V4, "-p", "udp", "--dport", "53", "-j", "ACCEPT"])
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-d", LAN_SUBNET_V4, "-p", "udp", "--sport", "53", "-j", "ACCEPT"])

    whitelist_ips = {"udp": [], "tcp": []}
    for proto in ("udp", "tcp"):
        path = os.path.join(proto, "whitelist_cidrs")
        if os.path.isfile(path):
            with open(path, "r") as f:
                whitelist_ips[proto] = [line.strip() for line in f if line.strip()]

    for ip in whitelist_ips.get("udp", []):
        subprocess.run([
            "sudo", "iptables", "-A", WHITELIST_CHAIN,
            "-s", LAN_SUBNET_V4, "-d", ip,
            "-p", "udp", "-j", "ACCEPT"
        ], check=True)
        subprocess.run([
            "sudo", "iptables", "-A", WHITELIST_CHAIN,
            "-s", ip, "-d", LAN_SUBNET_V4,
            "-p", "udp", "-j", "ACCEPT"
        ], check=True)

    for ip in whitelist_ips.get("tcp", []):
        subprocess.run([
            "sudo", "iptables", "-A", WHITELIST_CHAIN,
            "-s", LAN_SUBNET_V4, "-d", ip,
            "-p", "tcp", "-j", "ACCEPT"
        ], check=True)
        subprocess.run([
            "sudo", "iptables", "-A", WHITELIST_CHAIN,
            "-s", ip, "-d", LAN_SUBNET_V4,
            "-p", "tcp", "-j", "ACCEPT"
        ], check=True)

 #   # hardcoded UDPs for client viewing.
 #   subprocess.run([
 #       "sudo", "iptables", "-A", WHITELIST_CHAIN,
 #       "-s", LAN_SUBNET_V4, "-d", "172.64.153.56/32",
 #       "-p", "udp", "-j", "ACCEPT"
 #   ], check=True)
 #   # Inbound UDP replies from 74.125.247.0/24
 #   subprocess.run([
 #       "sudo", "iptables", "-A", WHITELIST_CHAIN,
 #       "-s", "74.125.247.0/24", "-d", LAN_SUBNET_V4,
 #       "-p", "udp", "-j", "ACCEPT"
 #   ], check=True)

    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-j", "LOG", "--log-prefix", LOG_PREFIX, "--log-level", "4"])
    subprocess.run(["sudo", "iptables", "-A", WHITELIST_CHAIN, "-j", "REJECT"])

# === Add rules safely ===
def allow_pair(client_ip, resolved_ip):
    if (client_ip, resolved_ip) in dns_seen_v4:
        return

    dns_seen_v4.add((client_ip, resolved_ip))

    allowed_ports = "80,123,443,1025:65535"
    try:
        subprocess.run([
        "sudo", "iptables", "-I", WHITELIST_CHAIN,
        "-s", client_ip, "-d", resolved_ip,
        "-p", "tcp", "-m", "multiport", "--dports", allowed_ports,
        "-j", "ACCEPT"
        ], check=True)
        
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN,
            "-s", resolved_ip, "-d", client_ip,
            "-p", "tcp", "-m", "multiport", "--sports", allowed_ports,
            "-j", "ACCEPT"
        ], check=True)
        
        # UDP between client and resolved IP
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN,
            "-s", client_ip, "-d", resolved_ip,
            "-p", "udp", "-m", "multiport", "--dports", allowed_ports,
            "-j", "ACCEPT"
        ], check=True)
        
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN,
            "-s", resolved_ip, "-d", client_ip,
            "-p", "udp", "-m", "multiport", "--sports", allowed_ports,
            "-j", "ACCEPT"
        ], check=True)
        
        # ICMP between client and resolved IP
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN,
            "-s", client_ip, "-d", resolved_ip,
            "-p", "icmp",# "-m", "multiport", "--dports", allowed_ports,
            "-j", "ACCEPT"
        ], check=True)
        
        subprocess.run([
            "sudo", "iptables", "-I", WHITELIST_CHAIN,
            "-s", resolved_ip, "-d", client_ip,
            "-p", "icmp", 
            "-j", "ACCEPT"
        ], check=True)

       # subprocess.run([
       #     "sudo", "iptables", "-I", WHITELIST_CHAIN,
       #     "-s", client_ip, "-d", resolved_ip,
       #     "-p", "tcp", "-m", "multiport", "--dports", "80,443,123,2000:65535",
       #     "-m", "state", "--state", "NEW,ESTABLISHED",
       #     "-j", "ACCEPT"
       # ], check=True)
       # 
       # # Allow inbound return TCP traffic (ESTABLISHED only)
       # subprocess.run([
       #     "sudo", "iptables", "-I", WHITELIST_CHAIN,
       #     "-s", resolved_ip, "-d", client_ip,
       #     "-p", "tcp",
       #     "-m", "state", "--state", "ESTABLISHED",
       #     "-j", "ACCEPT"
       # ], check=True)
       # 
       # # Allow NEW outbound UDP traffic in high port range
       # subprocess.run([
       #     "sudo", "iptables", "-I", WHITELIST_CHAIN,
       #     "-s", client_ip, "-d", resolved_ip,
       #     "-p", "udp", "-m", "multiport", "--dports", "443,2000:65535",
       #     "state", "--state", "NEW,ESTABLISHED",
       #     "-j", "ACCEPT"
       # ], check=True)
       # 
       # # Allow inbound UDP replies
       # subprocess.run([
       #     "sudo", "iptables", "-I", WHITELIST_CHAIN,
       #     "-s", resolved_ip, "-d", client_ip,
       #     "-p", "udp",
       #     "-m", "state", "--state", "ESTABLISHED",
       #     "-j", "ACCEPT"])
        log(f"[+] Rules inserted: {client_ip} ↔ {resolved_ip}")
    except subprocess.CalledProcessError as e:
        log(f"[!] iptables failed: {e}")
    except Exception as e:
        log(f"[!] Error inserting iptables rules: {e}")

# === Handle DNS packets ===
def handle_dns(packet):
    try:
        if not (packet.haslayer(DNSRR) and packet.haslayer(DNSQR)):
            return
        if not (packet.haslayer(IP) and packet.haslayer(UDP)):
            return

        ip_layer = packet.getlayer(IP)
        dns = packet.getlayer("DNS")
        if dns.qr != 1:
            return

        try:
            domain = dns.qd.qname.decode().rstrip('.').lower()
        except Exception as e:
            log(f"[!] Domain decode error: {e}")
            return

        
        # Check if domain is in whitelist
        in_whitelist = any(domain == base or domain.endswith("." + base) for base in whitelist_domains)

        ips = extract_valid_ips(dns)
        
        if not (in_whitelist or ips):
            log(f"[-] Ignored domain: {domain}")
            return

        client_ip = ip_layer.dst
        for resolved_ip in ips:
            log(f"[.] Matched {domain}: {client_ip} ↔ {resolved_ip}")
            allow_pair(str(client_ip), str(resolved_ip))

    except Exception as e:
        log(f"[!] Packet processing error: {e}")

def extract_valid_ips(dns):
    if not hasattr(dns, "an") or dns.ancount == 0:
        return []

    cname_targets = set()
    valid_ips = []

    rr = dns.an
    for _ in range(dns.ancount):
        if rr.type == 5:  # CNAME
            # Normalize to string without trailing dot
            cname_targets.add(rr.rdata.decode().rstrip('.'))
        rr = rr.payload

    rr = dns.an
    for _ in range(dns.ancount):
        if rr.type == 1 and rr.rdata != "0.0.0.0":
            name = rr.rrname.decode().rstrip('.')
            if not cname_targets or name in cname_targets:
                valid_ips.append(rr.rdata)
        rr = rr.payload

    return valid_ips

# === Main ===
def main():
    set_limits()
    load_whitelist()
    init_firewall()
    log(f"[*] Sniffing DNS on {LAN_IFACE}")
    sniff(filter="udp port 53", iface=LAN_IFACE, store=0, prn=handle_dns)

if __name__ == "__main__":
    main()
