# opencode session crash: "Invalid request parameters" (Venice 400)

Date: 2026-10-26

## Symptom

Venice API rejects every request in a session with:

```
400 "Bad Request: Invalid request parameters"
issues: [{ path: ["messages", 241, "content"],
          message: "String must not contain null bytes" }]
```

Every retry/new message 400s instantly; the session and any
continuations of it are unrecoverable until the poisoned history is fixed.

## Root cause

A bash tool command emitted a trailing NUL byte, which opencode stored
verbatim in the message part and re-sent to the provider on every call:

- Session: `ses_e869b4d57ffeA2Yb045gY4RtwG`
- Message: `msg_179768a53002nm5dqkR40byXcH` (2026-10-26 18:26)
- Part: `prt_1797686df001KfP4ae1MFQK6ia`
- Command: `su -c "getenforce; cat /proc/self/attr/current"`
- Output: `Enforcing\nu:r:magisk:s0\u0000`  <-- the NUL

`cat /proc/self/attr/*` on Android emits NUL-terminated values; the bash
tool does not sanitize them. Venice validates strictly, so the whole
session dies from that point on.

## Recovery (if needed again)

Strip the NUL from the part row directly:

```sh
python - <<'EOF'
import sqlite3
db = "/data/data/com.termux/files/home/.local/share/opencode/opencode.db"
con = sqlite3.connect(db)
row = con.execute(
    "SELECT data FROM part WHERE id='prt_1797686df001KfP4ae1MFQK6ia'"
).fetchone()
data = row[0].replace("\\u0000", "")  # adjust: data is JSON text
con.execute("UPDATE part SET data=? WHERE id='prt_1797686df001KfP4ae1MFQK6ia'",
            (data,))
con.commit()
EOF
```

(Back up `opencode.db` first. Then resume the session.)

## Prevention

- Never run commands whose output can contain NUL bytes, e.g.
  `cat /proc/self/attr/*` (SELinux contexts). Use `getenforce` alone, or
  pipe through `tr -d '\0'`.
- Upstream: opencode's bash tool should strip null/control bytes from
  tool output before persisting/sending. Report at
  https://github.com/anomalyco/opencode/issues

## Separate issue observed

`gemini-3-flash-preview` (title-generation model) gets `403 Forbidden`
from Venice on every session creation. Harmless but noisy; pick a
different small model for titles if it matters.
