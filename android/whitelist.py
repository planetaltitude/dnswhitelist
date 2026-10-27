"""Whitelist management helper for the Android DNS whitelist daemon.

The whitelist file (one lowercase domain per line, '#' comments allowed) is
the single source of truth shared by the daemon (reads, hot-reloads on mtime
change) and this helper (writes). Writes are atomic (temp file + os.replace)
so an edit can never be observed half-applied by the daemon's reload.

Usage:
    python whitelist.py add example.com [more.domains ...]
    python whitelist.py remove example.com [more.domains ...]
    python whitelist.py list
    python whitelist.py count
"""

import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_WHITELIST = os.path.join(HERE, "whitelist.txt")

# Hostname grammar — mirrors qname_is_safe() in the daemon (kept inline: the
# helper is stdlib-only and must not import the daemon module).
_HOSTNAME_ALLOWED = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")


def domain_is_safe(domain):
    """Same grammar the daemon enforces on load (qname_is_safe): entries
    gate firewall rule insertion, so anything outside RFC-1123 hostname
    form is rejected at write time."""
    if not domain or len(domain) > 253:
        return False
    if not set(domain) <= _HOSTNAME_ALLOWED:
        return False
    if ".." in domain or domain.startswith("."):
        return False
    for label in domain.split("."):
        if len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
    return True


def read_entries(path):
    """Read whitelist file. Returns (domains, lines) where domains is a
    lowercase set and lines preserves the original file for comment keeping."""
    if not os.path.isfile(path):
        return set(), []
    with open(path, "r") as f:
        lines = f.readlines()
    domains = {line.strip().lower() for line in lines
               if line.strip() and not line.strip().startswith("#")}
    return domains, lines


def write_whitelist(path, lines):
    """Atomically write lines (list of str, newline-terminated)."""
    directory = os.path.dirname(path) or "."
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix=".whitelist-", text=True)
    try:
        with os.fdopen(fd, "w") as f:
            f.writelines(lines)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def normalize(lines):
    """Render lines: strip, drop blanks, lowercase domains, keep comments,
    dedupe case-insensitively, sort domains (comments stay in place)."""
    seen = set()
    result = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            result.append(stripped + "\n")
        else:
            domain = stripped.lower()
            if domain not in seen:
                seen.add(domain)
                result.append(domain + "\n")
    return result


def sort_domains_only(lines):
    """Like normalize but sorts the domain block after leading comments."""
    comments = [l for l in lines if l.startswith("#")]
    domains = sorted({l for l in lines if not l.startswith("#")})
    return comments + domains


def cmd_add(path, domains):
    current, lines = read_entries(path)
    if lines and not all(l.endswith("\n") for l in lines):
        lines = [l.rstrip("\n") + "\n" for l in lines]
    if not lines or lines[-1].strip():
        lines.append("\n")
    added = []
    rejected = []
    for domain in domains:
        domain = domain.strip().lower().rstrip(".")
        if not domain or domain.startswith("#"):
            continue
        # The whitelist gates firewall rule insertion — reject entries that
        # are not valid hostnames (spaces, path components, non-ASCII,
        # overlong labels). Same grammar the daemon enforces on load.
        if not domain_is_safe(domain):
            rejected.append(domain)
            continue
        if domain not in current:
            lines.append(domain + "\n")
            added.append(domain)
    write_whitelist(path, lines)
    final, _ = read_entries(path)
    print(f"Added {len(added)} domain(s): {' '.join(added) if added else '(none new)'}")
    if rejected:
        print(f"Rejected {len(rejected)} invalid domain(s): "
              f"{' '.join(rejected)}", file=sys.stderr)
    print(f"Whitelist now has {len(final)} domains")
    return 0


def cmd_remove(path, domains):
    current, lines = read_entries(path)
    if not current:
        print(f"Whitelist empty or missing: {path}", file=sys.stderr)
        return 1
    removed = []
    doomed = {d.strip().lower().rstrip(".") for d in domains}
    new_lines = []
    for line in lines:
        stripped = line.strip().lower()
        if stripped and not stripped.startswith("#") and stripped in doomed:
            removed.append(stripped)
        else:
            new_lines.append(line)
    if not removed:
        print(f"None of the requested domains were present", file=sys.stderr)
        return 1
    write_whitelist(path, new_lines)
    final, _ = read_entries(path)
    print(f"Removed {len(removed)} domain(s): {' '.join(sorted(set(removed)))}")
    print(f"Whitelist now has {len(final)} domains")
    return 0


def cmd_list(path):
    domains, _ = read_entries(path)
    for domain in sorted(domains):
        print(domain)
    return 0


def cmd_count(path):
    domains, _ = read_entries(path)
    print(f"{len(domains)} domains")
    return 0


# === IP whitelist (per-proto files, linux organization) ===
# Linux keeps udp/whitelist_cidrs + tcp/whitelist_cidrs as independent
# lists; android mirrors that with ips_tcp.txt / ips_udp.txt (flat, since
# the android daemon reads paths from config). -p selects the proto file;
# no -p = both files (an entry allowed for both protocols).

_IP_NET_NAMES = {"tcp": "ips_tcp.txt", "udp": "ips_udp.txt"}
_HERE = os.path.dirname(os.path.abspath(__file__))


def read_ip_list(path):
    """Read IP whitelist file. Returns (networks, lines) — networks is a
    normalized set, lines preserves the original file for comment keeping."""
    if not os.path.isfile(path):
        return set(), []
    with open(path, "r") as f:
        lines = f.readlines()
    import ipaddress
    nets = set()
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            nets.add(str(ipaddress.ip_network(stripped, strict=False)))
        except ValueError:
            pass
    return nets, lines


def write_ip_list(path, lines):
    """Atomically write IP-list lines (temp file + os.replace)."""
    directory = os.path.dirname(path) or "."
    fd, temp_path = tempfile.mkstemp(dir=directory, prefix=".ips-", text=True)
    try:
        with os.fdopen(fd, "w") as f:
            f.writelines(lines)
        os.replace(temp_path, path)
    except Exception:
        if os.path.exists(temp_path):
            os.remove(temp_path)
        raise


def normalize_ip_lines(lines):
    """Render lines: drop blanks, normalize CIDRs, keep comments, dedupe,
    sort networks (comments stay in place)."""
    import ipaddress
    seen = set()
    result = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            result.append(stripped + "\n")
        else:
            try:
                net = str(ipaddress.ip_network(stripped, strict=False))
            except ValueError:
                result.append(stripped + "\n")  # preserve unparseable junk verbatim
                continue
            if net not in seen:
                seen.add(net)
                result.append(net + "\n")
    return result


def _ip_files(proto, base_dir):
    """Files to operate on for a -p selection. base_dir is the profile/
    whitelist folder (default: the helper's own directory)."""
    names = ([_IP_NET_NAMES[proto]] if proto in _IP_NET_NAMES
             else list(_IP_NET_NAMES.values()))
    return [os.path.join(base_dir, n) for n in names]


def cmd_add_ip(paths, entries):
    if not entries:
        print("Usage: whitelist.py add-ip [-p udp|tcp] <ip-or-cidr> ...",
              file=sys.stderr)
        return 2
    added_total = []
    rejected_total = []
    import ipaddress
    for path in paths:
        current, lines = read_ip_list(path)
        if lines and not all(l.endswith("\n") for l in lines):
            lines = [l.rstrip("\n") + "\n" for l in lines]
        if not lines or lines[-1].strip():
            lines.append("\n")
        added = []
        rejected = []
        for entry in entries:
            entry = entry.strip()
            if not entry or entry.startswith("#"):
                continue
            # The IP list gates firewall rule insertion — reject anything
            # that is not an IP or CIDR (same trust-boundary posture as the
            # domain whitelist).
            try:
                net = str(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                rejected.append(entry)
                continue
            if net not in current:
                lines.append(net + "\n")
                added.append(net)
        write_ip_list(path, lines)
        added_total.extend(added)
        rejected_total.extend(rejected)
    print(f"Added {len(added_total)} network(s): "
          f"{' '.join(added_total) if added_total else '(none new)'}")
    if rejected_total:
        print(f"Rejected {len(rejected_total)} invalid entry(ies): "
              f"{' '.join(rejected_total)}", file=sys.stderr)
    return 0


def cmd_remove_ip(paths, entries):
    removed_total = []
    for path in paths:
        current, lines = read_ip_list(path)
        if not current:
            continue
        removed = []
        new_lines = []
        import ipaddress
        doomed = set()
        for entry in entries:
            try:
                doomed.add(str(ipaddress.ip_network(entry, strict=False)))
            except ValueError:
                doomed.add(entry.strip())
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                new_lines.append(line)
                continue
            try:
                net = str(ipaddress.ip_network(stripped, strict=False))
            except ValueError:
                net = stripped
            if net in doomed:
                removed.append(net)
            else:
                new_lines.append(line)
        if removed:
            write_ip_list(path, new_lines)
            removed_total.extend(removed)
    if not removed_total:
        print("None of the requested networks were present", file=sys.stderr)
        return 1
    print(f"Removed {len(removed_total)} network(s): "
          f"{' '.join(sorted(set(removed_total)))}")
    return 0


def cmd_list_ips(paths):
    import ipaddress
    all_nets = set()
    for path in paths:
        nets, _ = read_ip_list(path)
        all_nets.update(nets)
    for net in sorted(all_nets, key=lambda n: ipaddress.ip_network(n)):
        print(net)
    return 0


def cmd_count_ips(paths):
    import ipaddress
    all_nets = set()
    for path in paths:
        nets, _ = read_ip_list(path)
        all_nets.update(nets)
    print(f"{len(all_nets)} networks")
    return 0


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    action = argv[0]
    args = argv[1:]
    if action in ("add", "remove") and not args:
        print(f"Usage: whitelist.py {action} <domain> [domain ...]", file=sys.stderr)
        return 2
    if action in ("add-ip", "remove-ip"):
        # -p udp|tcp selects the proto file; no -p = both files
        proto = None
        if args and args[0] == "-p":
            if len(args) < 2 or args[1] not in _IP_NET_NAMES:
                print("Usage: whitelist.py add-ip [-p udp|tcp] <ip-or-cidr> ...",
                      file=sys.stderr)
                return 2
            proto, args = args[1], args[2:]
        if not args:
            print(f"Usage: whitelist.py {action} [-p udp|tcp] <ip-or-cidr> ...",
                  file=sys.stderr)
            return 2
        paths = _ip_files(proto, os.path.dirname(DEFAULT_WHITELIST) or ".")
        if action == "add-ip":
            return cmd_add_ip(paths, args)
        return cmd_remove_ip(paths, args)
    if action == "list-ips":
        return cmd_list_ips(_ip_files(None, os.path.dirname(DEFAULT_WHITELIST) or "."))
    if action == "count-ips":
        return cmd_count_ips(_ip_files(None, os.path.dirname(DEFAULT_WHITELIST) or "."))
    if action == "add":
        return cmd_add(DEFAULT_WHITELIST, args)
    if action == "remove":
        return cmd_remove(DEFAULT_WHITELIST, args)
    if action == "list":
        return cmd_list(DEFAULT_WHITELIST)
    if action == "count":
        return cmd_count(DEFAULT_WHITELIST)
    print(f"Unknown action: {action}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
