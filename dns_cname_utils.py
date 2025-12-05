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


# Backwards compatibility with callers that still use the previous helper name.
extract_valid_ips_from_dns = extract_valid_ips
