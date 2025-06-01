import subprocess
import socket
import ipaddress
import re
import argparse
import os
import time
import datetime
from collections import defaultdict

WHITELIST_DOMAINS_FILE = "whitelist.txt"
WHITELIST_IPS_FILE = "whitelist_ips"
WHITELIST_RDNS_FILE = "whitelist_rdns"
WHITELIST_CIDRS_FILE = "whitelist_cidrs"
UNVERIFIED_IPS_FILE = "unverified_ips"

ip_regex = re.compile(r'\bSRC=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)|DST=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')
timestamp_regex = re.compile(r'^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})')

MAX_LOG_SIZE = 10 * 1024 * 1024  # 10MB

def rotate_if_needed(path):
    if os.path.isfile(path) and os.path.getsize(path) >= MAX_LOG_SIZE:
        timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        os.rename(path, f"{path}.{timestamp}")

def write_line(path, text):
    mode = "a"
    rotate_if_needed(path)
    with open(path, mode) as f:
        f.write(text + "\n")

def load_whitelist_domains():
    with open(WHITELIST_DOMAINS_FILE, "r") as f:
        domains = set(line.strip().lower() for line in f if line.strip())
    print(f"[+] Loaded {len(domains)} domains from whitelist")
    return domains

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0].rstrip('.').lower()
    except socket.herror:
        return None

def matches_whitelist(hostname, whitelist_domains):
    return any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in whitelist_domains
    )

def extract_ips_from_kernel_journal(since="-1h"):
    try:
        result = subprocess.run(
            ['journalctl', '-k', f'--since={since}'],
            capture_output=True, text=True, check=True
        )
        lines = result.stdout.splitlines()
        extracted = []

        for line in lines:
            if "DNS-WHITELIST" not in line:
                continue
            ts_match = timestamp_regex.match(line)
            timestamp = ts_match.group(1) if ts_match else datetime.datetime.now().isoformat()

            matches = ip_regex.findall(line)
            for src, dst in matches:
                ip = src or dst
                if not ip:
                    continue
                try:
                    ipaddress.IPv4Address(ip)
                    extracted.append((timestamp, ip))
                except ValueError:
                    continue

        print(f"[+] Extracted {len(extracted)} IPv4 addresses from kernel logs")
        return extracted

    except subprocess.CalledProcessError as e:
        print(f"[!] journalctl failed: {e}")
        return []

def combine_generalized_and_individual_blocks(ip_list, threshold=4):
    block_to_ips = defaultdict(list)
    all_ips = set()

    for ip_str in ip_list:
        try:
            ip = ipaddress.IPv4Address(ip_str)
            all_ips.add(ip)
            block = ipaddress.IPv4Network(f"{ip}/24", strict=False)
            block_to_ips[block].append(ip)
        except ValueError:
            continue

    final_cidrs = set()

    for block, ips in block_to_ips.items():
        if len(ips) >= threshold:
            final_cidrs.add(block)
        else:
            for ip in ips:
                final_cidrs.add(ipaddress.IPv4Network(f"{ip}/32"))

    sorted_final = sorted(final_cidrs, key=lambda net: (int(net.network_address), -net.prefixlen))
    print(f"[+] Output {len(sorted_final)} CIDRs (both /24s with ≥ {threshold} IPs and individual /32s)")
    return sorted_final

def _load_all_logged_ips():
    if not os.path.isfile(WHITELIST_IPS_FILE):
        return []
    ips = []
    with open(WHITELIST_IPS_FILE, "r") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            if "\t" in line:
                _, ip = line.split("\t", 1)
            else:
                ip = line
            ips.append(ip)
    return ips

def process_journal(since, overwrite=False):
    whitelist_domains = load_whitelist_domains()
    candidate = extract_ips_from_kernel_journal(since)

    matched_ips = []
    matched_rdns = []
    resolved = 0

    if overwrite:
        for path in [WHITELIST_IPS_FILE, WHITELIST_RDNS_FILE,
                     UNVERIFIED_IPS_FILE, WHITELIST_CIDRS_FILE]:
            rotate_if_needed(path)
            open(path, "w").close()

    for ts, ip in candidate:
        hostname = reverse_dns(ip)
        if hostname:
            resolved += 1
            if matches_whitelist(hostname, whitelist_domains):
                matched_ips.append(ip)
                matched_rdns.append(hostname)
                print(f"[✓] Matched: {ip} -> {hostname}")
                line_ip = ip if overwrite else f"{ts}\t{ip}"
                line_rdns = hostname if overwrite else f"{ts}\t{hostname}"
                write_line(WHITELIST_IPS_FILE, line_ip)
                write_line(WHITELIST_RDNS_FILE, line_rdns)
            else:
                print(f"[x] Does not match: {ip} -> {hostname}")
                line_un = ip if overwrite else f"{ts}\t{ip}"
                write_line(UNVERIFIED_IPS_FILE, line_un)
        
    print(f"[+] Resolved {resolved} of {len(candidate)} IPs to hostnames")
    print(f"[+] {len(matched_ips)} IPs matched the whitelist")

    if overwrite:
        ips_for_cidrs = matched_ips
    else:
        ips_for_cidrs = _load_all_logged_ips()

    cidrs = combine_generalized_and_individual_blocks(ips_for_cidrs, threshold=4)
    ts_cidr = datetime.datetime.now().isoformat()
    for cidr in cidrs:
        line_cidr = str(cidr) if overwrite else f"{ts_cidr}\t{cidr}"
        write_line(WHITELIST_CIDRS_FILE, line_cidr)

    print("[✓] Done.")

def main():
    parser = argparse.ArgumentParser(description="Extract IP whitelist from journal logs")
    parser.add_argument("-d", "--daemon", action="store_true", help="Run continuously")
    parser.add_argument("-o", "--overwrite", action="store_true", help="Overwrite output files")
    args = parser.parse_args()

    if args.daemon:
        while True:
            process_journal("-1min", overwrite=args.overwrite)
            time.sleep(60)
    else:
        process_journal("-1h", overwrite=args.overwrite)

if __name__ == "__main__":
    main()
