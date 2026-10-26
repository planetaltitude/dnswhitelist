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
    for domain in domains:
        domain = domain.strip().lower().rstrip(".")
        if not domain or domain.startswith("#"):
            continue
        if domain not in current:
            lines.append(domain + "\n")
            added.append(domain)
    write_whitelist(path, lines)
    final, _ = read_entries(path)
    print(f"Added {len(added)} domain(s): {' '.join(added) if added else '(none new)'}")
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


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    action, domains = argv[0], argv[1:]
    if action in ("add", "remove") and not domains:
        print(f"Usage: whitelist.py {action} <domain> [domain ...]", file=sys.stderr)
        return 2
    if action == "add":
        return cmd_add(DEFAULT_WHITELIST, domains)
    if action == "remove":
        return cmd_remove(DEFAULT_WHITELIST, domains)
    if action == "list":
        return cmd_list(DEFAULT_WHITELIST)
    if action == "count":
        return cmd_count(DEFAULT_WHITELIST)
    print(f"Unknown action: {action}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
