#!/usr/bin/env python3
"""Parse pulled logs into MongoDB collection."""

import os
import re
from datetime import datetime
from typing import Optional

from pymongo import MongoClient

from config_utils import load_script_config

DEFAULTS = {
    "log_dir": "~/log/whitelist",
    "mongo_uri": "mongodb://localhost:27017",
    "database": "dnswhitelist",
    "collection": "logs",
}

cfg = load_script_config("log_mongodb_ingest", DEFAULTS)
LOG_DIR = os.path.expanduser(cfg.get("log_dir", "~/log/whitelist"))
MONGO_URI = cfg.get("mongo_uri")
DB_NAME = cfg.get("database")
COLLECTION_NAME = cfg.get("collection")

client = MongoClient(MONGO_URI)
collection = client[DB_NAME][COLLECTION_NAME]

TS_REGEX = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


def parse_timestamp(line: str) -> Optional[datetime]:
    match = TS_REGEX.match(line)
    if match:
        try:
            return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    return None


def ingest() -> None:
    for device in os.listdir(LOG_DIR):
        device_dir = os.path.join(LOG_DIR, device)
        if not os.path.isdir(device_dir):
            continue
        for root, _dirs, files in os.walk(device_dir):
            for fname in files:
                if not fname.endswith('.log'):
                    continue
                path = os.path.join(root, fname)
                with open(path, 'r', errors='ignore') as f:
                    docs = []
                    for line in f:
                        ts = parse_timestamp(line)
                        docs.append({
                            "device": device,
                            "timestamp": ts,
                            "log_line": line.rstrip(),
                        })
                    if docs:
                        collection.insert_many(docs)


if __name__ == '__main__':
    ingest()
