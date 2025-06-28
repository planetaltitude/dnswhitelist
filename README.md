# DNS Whitelist

client -> local network interface -> stubby -> remote adguard DNS server

`dnswhitelist` implements a simple next-generation firewall (NGFW) that only allows connections to IP addresses returned in DNS responses for a configured set of domains.  The tools are useful for restricting a local network so that clients can only reach a limited list of destinations.

The repository provides several small Python scripts and helper shell scripts.  They are intended to be run on Linux systems where `iptables` is available and will require root privileges in order to modify firewall rules or capture packets.

## Features

- **Domain & IP Whitelisting** – `dns_whitelist_daemon_hardened.py` monitors DNS traffic and inserts `iptables` rules for addresses resolved from approved domains.  The companion script `extract_ip_whitelist.py` can pre-populate rules based on firewall logs.
- **Log Extraction** – scripts such as `dns_domain_list.py` and `extract_whitelist.py` parse DNS query logs to build the list of allowed domains.
- **Tethering Helpers** – shell scripts like `tether3.sh` and `tether4.sh` provide examples for setting up a Wi‑Fi hotspot and routing traffic through the whitelist firewall.
- **Encrypted DNS Setup** – `stubby_install.sh` installs and configures the `stubby` DNS‑over‑TLS resolver.

## Requirements

- Python 3
- [scapy](https://scapy.net/) for packet capturing (see `requirements.txt`)
- `iptables` and root privileges for manipulating firewall rules

## Usage

1. Review and edit `config.json` to match your network environment.  Each script reads its settings from the section that shares its filename.
2. Create a text file containing whitelisted domains (for example `whitelist.txt`).  The extraction scripts can help generate this list from DNS logs.
3. Run the daemon as root to enforce the policy:

   ```bash
   sudo python3 dns_whitelist_daemon_hardened.py
   ```

   The daemon will listen for DNS replies on the configured interface and maintain `iptables` rules permitting traffic only to the resolved addresses.
4. Use the helper scripts as needed:

   - `extract_ip_whitelist.py` – parse kernel logs with the `DNS-WHITELIST` prefix and produce lists of permitted IP addresses and CIDRs.
   - `dns_ip_tables_2.py` – generate an `iptables` script that allows HTTP/HTTPS access only to IPs resolved from the log file.
   - `tether3.sh`, `tether4.sh` – create a local Wi‑Fi network that routes through the whitelist firewall.

## Configuration File

`config.json` holds settings for all scripts.  Example entries include the network interface names, log file paths, and limits for the hardened daemon.  Adjust these values before running the tools.


