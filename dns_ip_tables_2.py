import json
from dns import resolver

LOG_FILE = "dns_query_logs.json"
DEVICE_NAME = "Starlink New"
OUTPUT_SCRIPT = "iptables_forward_whitelist.sh"
LOCAL_SUBNET = "192.168.45.0/24"
FIXED_DOMAINS = {"www.google.com", "google.com"}

# DNS Resolver setup
dns_resolver = resolver.Resolver(configure=True)
dns_resolver.timeout = 2
dns_resolver.lifetime = 2
print("Using resolvers:", dns_resolver.nameservers)

def load_domains_from_log(file_path):
    domains = set(FIXED_DOMAINS)  # Start with fixed domains
    with open(file_path, "r") as f:
        for line in f:
            try:
                entry = json.loads(line)
                if (
                    entry.get("device") == DEVICE_NAME and
                    entry.get("status") == "REQUEST_ALLOWED" and
                    entry.get("rrtype") == "A"
                ):
                    domains.add(entry.get("domain"))
            except json.JSONDecodeError:
                continue
    return domains

def resolve_domains_to_ips(domains):
    ip_set = set()
    for domain in domains:
        print(domain)
        try:
            answers = dns_resolver.resolve(domain, 'A')
            for rdata in answers:
                ip_set.add(rdata.address)
                print(rdata.address)
        except Exception:
            continue  # Skip domains that can't resolve
    return ip_set

def write_iptables_script(ip_addresses, output_file):
    with open(output_file, "w") as f:
        f.write("#!/bin/bash\n")
        f.write("iptables -F FORWARD\n\n")
        
        # Allow HTTP/HTTPS to resolved IPs
        for ip in sorted(ip_addresses):
            f.write(f"# Allow HTTP/HTTPS to {ip}\n")
            f.write(f"iptables -A FORWARD -d {ip} -p tcp --dport 80 -j ACCEPT\n")
            f.write(f"iptables -A FORWARD -d {ip} -p tcp --dport 443 -j ACCEPT\n")
            # Allow response traffic from those IPs to local subnet
            f.write(f"iptables -A FORWARD -s {ip} -d {LOCAL_SUBNET} -j ACCEPT\n\n")
        
        # Allow DNS queries from local subnet
        f.write("# Allow DNS queries from local subnet to local resolver\n")
        f.write(f"iptables -A FORWARD -s {LOCAL_SUBNET} -p udp --dport 53 -j ACCEPT\n")
        f.write(f"iptables -A FORWARD -d {LOCAL_SUBNET} -p udp --sport 53 -j ACCEPT\n\n")

        f.write(f'iptables -A FORWARD -j LOG --log-prefix "IPTables-Dropped: " --log-level 4\n')

        # Drop everything else
        f.write("iptables -A FORWARD -j DROP\n")
    
    print(f"iptables FORWARD whitelist with port restrictions written to: {output_file}")

if __name__ == "__main__":
    domains = load_domains_from_log(LOG_FILE)
    print(f"Total domains (including fixed): {len(domains)}")

    ip_addresses = resolve_domains_to_ips(domains)
    print(f"Resolved {len(ip_addresses)} unique IP addresses.")

    write_iptables_script(ip_addresses, OUTPUT_SCRIPT)
