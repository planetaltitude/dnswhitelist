# DNS Whitelist

client -> local network interface (tether or VPN) -> stubby -> remote adguard DNS server

`dnswhitelist` implements a simple next-generation firewall (NGFW) that only allows connections to IP addresses returned in DNS responses, as well as whitelisted IP blocks.

## Firewall
- **Log Extraction** – `extract_whitelist.py` parses DNS query logs to build the list of allowed domains. `extract_ip_whitelist.py` does the same for IP addresses using reverse DNS and the DNS whitelist.
- **Domain & IP Whitelisting** – `dns_whitelist_daemon_hardened.py` ingests the IP whitelist. It monitors DNS traffic and inserts `iptables` rules for addresses successfully resolved. It can also be configured to do its own filtering using the whitelist, but by default assumes successful DNS resolution means that the query passed the upstream DNS filter.
- **Tethering Helpers** – `tether4.sh` sets up a Wi‑Fi hotspot and routes tethered traffic through the firewall.
- **Encrypted DNS Setup** – `stubby_install.sh` installs and configures the `stubby` DNS‑over‑TLS resolver, which endpoints DNS quries from the client and (re)encrypts them to forward to the remote server (Adguard by default).

## Usage
1. Set up an Adguard DNS server with your desired DNS filter list.
2. Review and edit `config.json` to match your network environment.  Each script reads its settings from the section that shares its filename.
3. Start the tethering (`tether4`) (optional).
4. Run `dns_whitelist_daemon_hardened.py`, which starts the firewall.
