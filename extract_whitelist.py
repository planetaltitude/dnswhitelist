import json
from config_utils import load_script_config

cfg = load_script_config("extract_whitelist")

INPUT_FILE = cfg["INPUT_FILE"]
OUTPUT_FILE = cfg["OUTPUT_FILE"]
DEVICE_NAME = cfg["DEVICE_NAME"]
FIXED_DOMAINS = set(cfg.get("FIXED_DOMAINS", []))

def extract_domains_with_constraints(input_path):
    domains = set(FIXED_DOMAINS)
    with open(input_path, "r") as f:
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

def write_whitelist(domains, output_path):
    with open(output_path, "w") as f:
        for domain in sorted(domains):
            f.write(f"{domain}\n")
    print(f"Wrote {len(domains)} domains to {output_path}")

if __name__ == "__main__":
    domains = extract_domains_with_constraints(INPUT_FILE)
    write_whitelist(domains, OUTPUT_FILE)
