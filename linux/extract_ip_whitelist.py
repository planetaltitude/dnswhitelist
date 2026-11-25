import subprocess
import socket
import ipaddress
import re
import argparse
import os
import time
import datetime
from collections import defaultdict
from config_utils import load_script_config
from dns_cname_utils import extract_valid_ips
from scapy.all import DNS, DNSQR, IP, UDP, conf, sr1

cfg = load_script_config("extract_ip_whitelist")

WHITELIST_DOMAINS_FILE = cfg["WHITELIST_DOMAINS_FILE"]
OUTPUT_DIR_UDP = os.path.join(cfg["OUTPUT_DIR_UDP"])
OUTPUT_DIR_TCP = os.path.join(cfg["OUTPUT_DIR_TCP"])

WHITELIST_IPS_FILE = cfg["WHITELIST_IPS_FILE"]
WHITELIST_RDNS_FILE = cfg["WHITELIST_RDNS_FILE"]
WHITELIST_CIDRS_FILE = cfg["WHITELIST_CIDRS_FILE"]
UNVERIFIED_IPS_FILE = cfg["UNVERIFIED_IPS_FILE"]
DNS_LOG_FILE = cfg.get("DNS_LOG_FILE", "dns_whitelist_daemon_hardened.log")
INTERLEAVED_LOG_FILE = cfg.get("INTERLEAVED_LOG_FILE", "dns_blocked_interleaved.log")

ip_regex = re.compile(r'\bSRC=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)|DST=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)')
proto_regex = re.compile(r"PROTO=(\w+)")
timestamp_regex = re.compile(r'^(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})')
dns_ip_regex = re.compile(r'Matched .*?: [0-9.]+ ↔ ([0-9.]+)')

MAX_LOG_SIZE = int(cfg["MAX_LOG_SIZE"])


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def rotate_if_needed(path):
    if os.path.isfile(path) and os.path.getsize(path) >= MAX_LOG_SIZE:
        timestamp = datetime.datetime.now().strftime("%Y%m%d%H%M%S")
        os.rename(path, f"{path}.{timestamp}")


def write_line(dir_path, filename, text):
    ensure_dir(dir_path)
    path = os.path.join(dir_path, filename)
    rotate_if_needed(path)
    with open(path, "a") as f:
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


def _query_forward_dns(hostname, timeout=2):
    nameserver = conf.nameservers[0] if conf.nameservers else "8.8.8.8"
    try:
        return sr1(
            IP(dst=nameserver) / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname=hostname)),
            timeout=timeout,
            verbose=0,
        )
    except Exception:
        return None


def ptr_matches_forward_resolution(ip, hostname):
    response = _query_forward_dns(hostname)
    resolved_ips = set(extract_valid_ips(response)) if response else set()
    visited_hosts = {hostname}

    if response and hasattr(response, "an") and response.ancount:
        rr = response.an
        for _ in range(response.ancount):
            name = rr.rrname.decode().rstrip(".").lower()
            visited_hosts.add(name)
            if rr.type == 5:  # CNAME
                cname_target = rr.rdata.decode().rstrip(".").lower()
                visited_hosts.add(cname_target)
            rr = rr.payload

    return ip in resolved_ips, resolved_ips, visited_hosts

def matches_whitelist(hostname, whitelist_domains):
    return any(
        hostname == domain or hostname.endswith("." + domain)
        for domain in whitelist_domains
    )


def parse_timestamp(ts_str):
    try:
        return datetime.datetime.strptime(ts_str, "%b %d %H:%M:%S").replace(year=datetime.datetime.now().year)
    except ValueError:
        return datetime.datetime.now()


def load_dns_log_entries(path):
    entries = []
    if not os.path.isfile(path):
        return entries
    with open(path, "r") as f:
        for line in f:
            ts_match = timestamp_regex.match(line)
            if not ts_match:
                continue
            ts_str = ts_match.group(1)
            dt = parse_timestamp(ts_str)
            entries.append((dt, line.strip()))
    return entries


def extract_allowed_ips_from_dns_entries(entries):
    allowed_ips = set()
    for _, line in entries:
        ip_match = dns_ip_regex.search(line)
        if ip_match:
            allowed_ips.add(ip_match.group(1))
    return allowed_ips


def write_interleaved_log(entries):
    ensure_dir(os.path.dirname(INTERLEAVED_LOG_FILE) or ".")
    rotate_if_needed(INTERLEAVED_LOG_FILE)
    entries.sort(key=lambda x: x[0])
    with open(INTERLEAVED_LOG_FILE, "a") as f:
        for _, line in entries:
            f.write(line + "\n")

def extract_entries_from_kernel_journal(since="-1h"):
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
            ts_str = ts_match.group(1) if ts_match else ""
            dt = parse_timestamp(ts_str)

            proto_match = proto_regex.search(line)
            proto = proto_match.group(1).lower() if proto_match else None
            if proto not in {"udp", "tcp"}:
                continue

            matches = ip_regex.findall(line)
            for src, dst in matches:
                ip = src or dst
                if not ip:
                    continue
                try:
                    ipaddress.IPv4Address(ip)
                    extracted.append({
                        "ts": ts_str,
                        "dt": dt,
                        "ip": ip,
                        "proto": proto,
                        "line": line.strip(),
                    })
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

def _load_all_logged_ips(dir_path):
    path = os.path.join(dir_path, WHITELIST_IPS_FILE)
    if not os.path.isfile(path):
        return []
    ips = []
    with open(path, "r") as f:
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

def extract_ip_addresses(since, overwrite=False):
    whitelist_domains = load_whitelist_domains()
    dns_entries = load_dns_log_entries(DNS_LOG_FILE)
    kernel_entries = extract_entries_from_kernel_journal(since)

    matched_ips = {"udp": [], "tcp": []}
    resolved = 0

    dirs = {"udp": OUTPUT_DIR_UDP, "tcp": OUTPUT_DIR_TCP}

    if overwrite:
        for proto in dirs:
            for fname in [WHITELIST_IPS_FILE, WHITELIST_RDNS_FILE,
                           UNVERIFIED_IPS_FILE, WHITELIST_CIDRS_FILE]:
                path = os.path.join(dirs[proto], fname)
                rotate_if_needed(path)
                ensure_dir(dirs[proto])
                open(path, "w").close()

    combined_entries = dns_entries + [(e["dt"], e["line"]) for e in kernel_entries]
    write_interleaved_log(combined_entries)

    allowed_ips = extract_allowed_ips_from_dns_entries(dns_entries)

    for entry in kernel_entries:
        ts = entry["ts"]
        ip = entry["ip"]
        proto = entry["proto"]
        hostname = reverse_dns(ip)
        print(ts)
        if hostname:
            resolved += 1
            matches_forward, forward_ips, visited_hosts = ptr_matches_forward_resolution(ip, hostname)
            cname_whitelisted = any(matches_whitelist(h, whitelist_domains) for h in visited_hosts)
            forward_list = ",".join(sorted(forward_ips)) if forward_ips else "no forward DNS match"

            if not matches_forward:
                print(f"[x] {proto.upper()} {ip} -> {hostname} PTR/forward mismatch ({forward_list})")
                if ip not in allowed_ips:
                    write_line(dirs[proto], UNVERIFIED_IPS_FILE, f"{ts}\t{ip}\t{hostname}\t{forward_list}")
                else:
                    print(f"[~] {ip} observed in DNS logs")
                continue

            if matches_whitelist(hostname, whitelist_domains) or cname_whitelisted:
                matched_ips[proto].append(ip)
                used_name = hostname if matches_whitelist(hostname, whitelist_domains) else next(
                    (h for h in visited_hosts if matches_whitelist(h, whitelist_domains)),
                    hostname,
                )
                print(f"[✓] {proto.upper()} {ip} -> {hostname} (via {used_name})")
                line_ip = ip if overwrite else f"{ts}\t{ip}"
                line_rdns = f"{ts}\t{hostname}"
                write_line(dirs[proto], WHITELIST_IPS_FILE, line_ip)
                write_line(dirs[proto], WHITELIST_RDNS_FILE, line_rdns)
            else:
                print(f"[x] {proto.upper()} {ip} -> {hostname} not in whitelist")
                if ip not in allowed_ips:
                    write_line(dirs[proto], UNVERIFIED_IPS_FILE, f"{ts}\t{ip}\t{hostname}")
                else:
                    print(f"[~] {ip} observed in DNS logs")
        else:
            print(f"[ ] {proto.upper()} {ip} unresolved")
            if ip not in allowed_ips:
                line_un = f"{ts}\t{ip}"
                write_line(dirs[proto], UNVERIFIED_IPS_FILE, line_un)
            else:
                print(f"[~] {ip} observed in DNS logs")

    print(f"[+] Resolved {resolved} of {len(kernel_entries)} IPs")

    for proto in dirs:
        if overwrite:
            ips_for_cidrs = matched_ips[proto]
        else:
            ips_for_cidrs = _load_all_logged_ips(dirs[proto])
        cidrs = combine_generalized_and_individual_blocks(ips_for_cidrs, threshold=4)
        for cidr in cidrs:
            write_line(dirs[proto], WHITELIST_CIDRS_FILE, str(cidr))

    print("[✓] Done.")

def main():
    parser = argparse.ArgumentParser(description="Extract IP whitelist from journal logs")
    parser.add_argument("-d", "--daemon", action="store_true", help="Run continuously")
    parser.add_argument("-o", "--overwrite", action="store_true", help="Overwrite output files")
    args = parser.parse_args()

    if args.daemon:
        while True:
            extract_ip_addresses("-1min", overwrite=args.overwrite)
            time.sleep(60)
    else:
        extract_ip_addresses("-26h", overwrite=args.overwrite)

if __name__ == "__main__":
    main()
