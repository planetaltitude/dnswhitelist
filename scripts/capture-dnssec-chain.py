#!/data/data/com.termux/files/usr/bin/python3
"""Run ON THE PHONE (Termux): capture the real DNSSEC chain fixtures.

The desktop's DNS is hijacked to a non-DNSSEC resolver (all :53 traffic
lands on the local resolver regardless of destination), so the chain
fixtures — the REAL RRSIGs/DNSKEYs/DS records the validator must
verify — can only be captured from the phone, whose in-tunnel resolver
(10.64.0.1) serves DNSSEC data.

Usage (Termux, AS ROOT — the phone's fail-closed OUTPUT guard only
accepts :53 via the tunnel for uid 0, the daemon; a non-root capture
hits the REJECT tail and times out):
  su -c python3 capture-dnssec-chain.py > dnssec-captures.json
Then copy the JSON to the dev machine (the test generates the fixtures
from it: tests/dnssec.rs's real-world vector test).

The queries mirror the daemon's chain queries exactly: CD=1, DO=1,
EDNS payload 1232, the TC->TCP fallback (RFC 7766).
"""
import socket, struct, time, json, sys

DNS = ("10.64.0.1", 53)

def enc_name(name):
    out = b""
    for label in name.strip(".").split("."):
        if label:
            out += bytes([len(label)]) + label.encode()
    return out + b"\x00"

def build_query(name, qtype, qid):
    out = struct.pack(">HHHHHH", qid, 0x0110, 1, 0, 0, 1)  # RD | CD
    out += enc_name(name) + struct.pack(">HH", qtype, 1)
    out += b"\x00" + struct.pack(">HHIH", 41, 1232, 0x8000, 0)  # OPT, DO
    return out

def udp_query(q):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(8)
    try:
        s.sendto(q, DNS)
        return s.recvfrom(4096)[0]
    finally:
        s.close()

def tcp_query(q):
    s = socket.create_connection(DNS, timeout=8)
    try:
        s.sendall(struct.pack(">H", len(q)) + q)
        n = struct.unpack(">H", s.recv(2))[0]
        buf = b""
        while len(buf) < n:
            buf += s.recv(n - len(buf))
        return buf
    finally:
        s.close()

def query_tc_aware(name, qtype, qid):
    # THE ID+ECHO VERIFICATION: without it a late response from an
    # earlier query gets captured (the root DNSKEY capture did — rcode 9
    # NOTAUTH, zero records: a mismatched reply). Retry on mismatch.
    for attempt in range(4):
        q = build_query(name, qtype, qid)
        data = udp_query(q)
        if data[2] & 0x02:  # TC
            data = tcp_query(q)
        # the echo check: the ID matches AND the question name+type echo
        if data[:2] == q[:2] and data[2] & 0x80 == 0:
            # compare the question sections byte-for-byte
            qend = q.index(b"\x00", 12) + 5  # the question end (name+qtype+qclass)
            if data[12:qend] == q[12:qend]:
                return data
        time.sleep(0.4)
    raise RuntimeError(f"no matching response for {name} {qtype} after retries")

epoch = int(time.time())
caps = []
qid = 0x5353
sets = [
    ("mullvad.net", [("A", 1), ("DS", 43), ("DNSKEY", 48)]),
    ("net", [("DS", 43), ("DNSKEY", 48)]),
    (".", [("DNSKEY", 48, "tcp")]),
    ("github.com", [("A", 1), ("DS", 43), ("DNSKEY", 48)]),
    ("com", [("DS", 43), ("DNSKEY", 48)]),
    ("crates.io", [("A", 1), ("DS", 43), ("DNSKEY", 48)]),
    ("io", [("DS", 43), ("DNSKEY", 48)]),
]
for name, qts in sets:
    for entry in qts:
        qtn, qt = entry[0], entry[1]
        force_tcp = len(entry) > 2 and entry[2] == "tcp"
        qid += 1
        try:
            if force_tcp:
                q = build_query(name, qt, qid)
                data = tcp_query(q)
            else:
                data = query_tc_aware(name, qt, qid)
            caps.append({"name": name, "qtype": qt, "qtype_name": qtn,
                         "hex": data.hex(), "len": len(data)})
            print(f"OK {name} {qtn}: {len(data)}B rcode={data[3] & 0xF} "
                  f"an={int.from_bytes(data[6:8], 'big')}", file=sys.stderr)
        except Exception as e:
            print(f"FAIL {name} {qtn}: {e}", file=sys.stderr)
        time.sleep(0.3)

json.dump({"epoch": epoch, "captures": caps}, open("dnssec-captures.json", "w"))
print(f"epoch: {epoch}  captures: {len(caps)}  -> dnssec-captures.json")
print("EXPECT: the DS/DNSKEY answers with an>=1 AND RRSIGs present —")
print("if an answer lacks RRSIGs the upstream is not serving DNSSEC data")
print("and the validator's refusals are CORRECT (the upstream is the bug).")
