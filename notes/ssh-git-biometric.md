# SSH git operations need on-device biometric (hardware-backed key)

The GitHub remote (`git@github.com:planetaltitude/dnswhitelist.git`)
authenticates with `ssh_git_lemonshark_0` — an ECDSA key in the
hardware keystore with the **user-auth-required** bit set. Every
signing operation (i.e. every `git push` / fetch over ssh) raises an
on-device biometric prompt.

## Symptoms

- `C_Sign failed: 5` / `sign_and_send_pubkey: signing failed ...`
  `unexpected internal error` → `Permission denied (publickey)`
  = the biometric prompt was missed, timed out, or the user wasn't
  present. **The failure is silent from the CLI's perspective** — it
  looks like a network/auth outage but is just an unanswered prompt.
- `unix_listener_tmp: bind ".../.ssh/agent/...": No such file or
  directory` / `main: Couldn't prepare agent socket` → the agent
  socket dir `~/.ssh/agent/` was cleaned up (tmpfs/tmp hygiene).
  `mkdir -p ~/.ssh/agent` restores it.

## Rules for agent sessions

1. **Wait for the user before retrying a push** — the retry needs
   their biometric. A blind retry loop just accumulates `C_Sign
   failed: 5` noise. Tell the user a push is pending, let them
   authenticate, then retry once.
2. Retry exactly once after the user confirms presence; report the
   full ssh error (not just the "Permission denied" tail) if it fails
   again.
3. If the agent socket dir is missing, create it before diagnosing
   anything else.
