#!/usr/bin/env python3
"""Daemon on the management server to pull logs from remote endpoints."""

import os
import subprocess
import time

from config_utils import load_script_config

DEFAULTS = {
    "log_dir": "~/log/whitelist",
    "interval": 60,
    "endpoints": [],  # Each: {"device": str, "host": str, "user": str, "remote_path": str}
}

cfg = load_script_config("log_pull_daemon", DEFAULTS)

LOG_DIR = os.path.expanduser(cfg.get("log_dir", "~/log/whitelist"))
INTERVAL = int(cfg.get("interval", 60))
ENDPOINTS = cfg.get("endpoints", [])


def sync_once():
    os.makedirs(LOG_DIR, exist_ok=True)
    for ep in ENDPOINTS:
        device = ep.get("device")
        host = ep.get("host")
        if not device or not host:
            continue
        user = ep.get("user", "")
        remote_path = ep.get("remote_path", "~/log/whitelist")
        dest = os.path.join(LOG_DIR, device)
        os.makedirs(dest, exist_ok=True)
        src = f"{user + '@' if user else ''}{host}:{remote_path}/"
        try:
            subprocess.run(["rsync", "-az", src, dest], check=True)
        except Exception:
            # best effort; skip failures to keep daemon running
            continue


def main():
    while True:
        sync_once()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
