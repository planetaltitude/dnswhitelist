#!/usr/bin/env python3
"""Remove duplicate entries from tcp/whitelist_cidrs and udp/whitelist_cidrs.

This script loads each file, drops repeated lines while preserving order,
then writes the compacted list back to disk.
"""

import argparse
import os
from typing import Iterable


def _unique_preserve_order(lines: Iterable[str]) -> list[str]:
    seen = set()
    unique = []
    for line in lines:
        if line not in seen:
            seen.add(line)
            unique.append(line)
    return unique


def compact(base_dir: str = ".") -> None:
    for proto in ("udp", "tcp"):
        path = os.path.join(base_dir, proto, "whitelist_cidrs")
        if not os.path.isfile(path):
            print(f"[!] {path} not found, skipping")
            continue
        with open(path, "r") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        unique = _unique_preserve_order(lines)
        with open(path, "w") as f:
            for line in unique:
                f.write(line + "\n")
        print(f"[+] {proto}: reduced {len(lines)} -> {len(unique)} entries")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Remove duplicates from tcp/udp whitelist_cidrs files"
    )
    parser.add_argument(
        "-b",
        "--base-dir",
        default=".",
        help="Base directory containing tcp/ and udp/ directories",
    )
    args = parser.parse_args()
    compact(args.base_dir)


if __name__ == "__main__":
    main()
