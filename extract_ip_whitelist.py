import subprocess
import socket
import ipaddress
import re
from collections import defaultdict

WHITELIST_DOMAINS_FILE = "whitelist.txt"
WHITELIST_IPS_FILE = "whitelist_ips"
WHITELIST_RDNS_FILE = "whitelist_rdns"
WHITELIST_CIDRS_FILE = "whitelist_cidrs"

ip_regex = re.compile(r'\bSRC=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)|DST=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')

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

def extract_ips_from_kernel_journal():
    try:
        result = subprocess.run(
            ['journalctl', '-k', '--since=-1h'],
            capture_output=True, text=True, check=True
        )
        lines = result.stdout.splitlines()
        extracted = set()

        for line in lines:
            if "DNS-WHITELIST" in line:
                matches = ip_regex.findall(line)
                for src, dst in matches:
                    ip = src or dst
                    if ip:
                        try:
                            ipaddress.IPv4Address(ip)
                            extracted.add(ip)
                        except ValueError:
                            continue

        print(f"[+] Extracted {len(extracted)} unique IPv4 addresses from kernel logs")
        return list(extracted)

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

def main():
    whitelist_domains = load_whitelist_domains()
    candidate_ips = extract_ips_from_kernel_journal()

    matched_ips = []
    matched_rdns = []
    resolved = 0

    for ip in candidate_ips:
        hostname = reverse_dns(ip)
        if hostname:
            resolved += 1
            if matches_whitelist(hostname, whitelist_domains):
                matched_ips.append(ip)
                matched_rdns.append(hostname)
                print(f"[✓] Matched: {ip} -> {hostname}")
            else: 
                print(f"[x] Does not match: {ip} -> {hostname}")

    print(f"[+] Resolved {resolved} of {len(candidate_ips)} IPs to hostnames")
    print(f"[+] {len(matched_ips)} IPs matched the whitelist")

    with open(WHITELIST_IPS_FILE, "w") as f_ip, \
         open(WHITELIST_RDNS_FILE, "w") as f_rdns:
        for ip, rdns in zip(matched_ips, matched_rdns):
            f_ip.write(ip + "\n")
            f_rdns.write(rdns + "\n")

    cidrs = combine_generalized_and_individual_blocks(matched_ips, threshold=4)
    with open(WHITELIST_CIDRS_FILE, "w") as f_cidr:
        for cidr in cidrs:
            f_cidr.write(str(cidr) + "\n")

    print("[✓] Done.")

if __name__ == "__main__":
    main()
