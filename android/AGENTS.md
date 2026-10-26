# AGENTS.md — notes for future agent sessions

## opencode sessions dying with "Invalid request params" / Venice 400

If a session starts failing every step with
`AI_APICallError: Bad Request` → `"Invalid request parameters"` from
Venice, a tool output in the session history contains **NUL bytes**
(Venice rejects them: `"String must not contain null bytes"`).

How to diagnose:

```sh
python - <<'EOF'
import sqlite3, json
con = sqlite3.connect(
    "/data/data/com.termux/files/home/.local/share/opencode/opencode.db")
sid = "<failing session id>"
for (mid, data) in con.execute("SELECT id, data FROM part WHERE session_id=?", (sid,)):
    d = json.loads(data)
    if d.get("type") == "tool":
        out = str(d.get("state", {}).get("output", ""))
        if "\x00" in out:
            print("NUL in part", mid, "tool:", d.get("tool"))
EOF
```

Fix: strip the NUL from that part row (back up `opencode.db` first),
then resume the session. Full writeup:
`notes/opencode-null-byte-session-crash.md`

Prevention — do NOT run these raw in this repo's sessions (Android/Termux
outputs NUL-terminated values):

- `cat /proc/self/attr/*` (SELinux context) → use `getenforce`, or pipe
  through `tr -d '\0'`
- Any command reading Linux procfs/sysfs attribute files → always
  `| tr -d '\0'` before letting opencode capture the output.

Other known-noise issues:

- `gemini-3-flash-preview` (opencode title-gen via Venice) returns 403
  Forbidden on every session creation — harmless, ignore or change the
  small model.
