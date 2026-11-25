#!/usr/bin/env python3
"""Daemon on the log server to summarize firewall logs daily using the OpenAI API."""

import datetime
import os
import time

from config_utils import load_script_config
from openai import OpenAI

DEFAULTS = {
    "root_dir": "~/log/whitelist",
    "interval": 24 * 60 * 60,
}

cfg = load_script_config("log_server_summary_daemon", DEFAULTS)

ROOT_DIR = os.path.expanduser(cfg.get("root_dir", "~/log/whitelist"))
INTERVAL = int(cfg.get("interval", 24 * 60 * 60))


def build_prompt(blocked_log, dns_log):
    return (
        "Summarize malicious traffic observed in the following logs. "
        "Look for IPs that were blocked but have no reverse DNS entries "
        "in the whitelist.\n\nBlocked packets log:\n"
        + blocked_log
        + "\n\nDNS whitelist daemon log:\n"
        + dns_log
    )


def summarize(blocked_path, dns_path):
    with open(blocked_path, "r", errors="ignore") as f:
        blocked = f.read()
    with open(dns_path, "r", errors="ignore") as f:
        dns = f.read()
    client = OpenAI()
    prompt = build_prompt(blocked, dns)
    resp = client.responses.create(model="gpt-4o-mini", input=prompt)
    return resp.output_text


def run_once():
    if not os.path.isdir(ROOT_DIR):
        return
    ts = datetime.datetime.utcnow().strftime("%Y%m%d")
    for server in os.listdir(ROOT_DIR):
        server_root = os.path.join(ROOT_DIR, server)
        if not os.path.isdir(server_root):
            continue
        blocked = os.path.join(server_root, "blocked_packets.log")
        dnslog = os.path.join(server_root, "dns_whitelist_daemon.log")
        if not (os.path.exists(blocked) and os.path.exists(dnslog)):
            continue
        try:
            summary = summarize(blocked, dnslog)
            out_path = os.path.join(server_root, f"summary_{ts}.log")
            with open(out_path, "w") as f:
                f.write(summary)
        except Exception:
            # best effort; skip failures to keep daemon running
            continue


def main():
    while True:
        run_once()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
