# Getting started — daily use with an Ethernet tether and a new security key

How a DNS query moves through the system:

```
tethered client (wlan1 / eth0)
   │  plaintext :53  (all port-53 traffic is redirected to the daemon)
   ▼
Root Rust daemon :5353
   ├─ not whitelisted → REJECTed (fail-closed, logged)
   └─ whitelisted → resolved via upstream DNS (default 10.64.0.1)
        ├─ IPs learned → per-client ACCEPT rules inserted
        └─ everything else stays blocked at the firewall
```

## Pre-reqs

You need: a client device (the *client*) with an Ethernet or USB-C port,
DNS Whitelist running on a rooted GrapheneOS phone (the *server*), an
Ethernet cable, and up to two USB-C Ethernet adapters.

## Basic connectivity

1. Set a screen-lock PIN (Settings search → Device unlock → Screen lock).
2. Set a screen-lock fingerprint (Settings search → Device unlock →
   Fingerprint).
3. Connect the server phone to your upstream: cellular or Wi-Fi network.
4. Open your VPN app (Mullvad, …) and connect it.
5. Enroll your screenlock in the DNS Whitelist app (the **Enroll screen
   lock** button in Domains).
6. Check: in DNS Whitelist → Settings, make sure the daemon is enabled.
   Navigate to Logs and look for `UDP resolver listening on :5353`.
7. Connect the client to the server: client ↔ USB-C/Ethernet dongle ↔
   Ethernet cable ↔ USB-C/Ethernet adapter or the client's Ethernet port.
8. In the VPN Hotspot app, toggle Tethering → **Ethernet tethering**.
   Immediately toggle the `eth0` switch above it — this routes tether
   traffic through the VPN egress.
9. In VPN Hotspot, verify the client connected (you should see a
   **Clients (1)** icon). Verify that VPN Hotspot found a `tun` upstream
   in **Settings → Upstream network interface** AND **Settings → Fallback
   upstream interface** — set both, and re-verify after changing network
   interfaces. If you don't see a client, try re-plugging the Ethernet
   cable on the client side: that can trigger the client's
   DNS/network code to re-scan its interfaces and initiate DHCP.
10. Return to DNS Whitelist and verify that you now see client DNS
    requests in the logs. You don't have any domains whitelisted yet, so
    everything should be blocked — you can see the raw IP blocks as well
    (`Raw block:`).

## Whitelist a domain

11. Find one of the domains being blocked in the Logs and tap the small
    text to the right (`whitelist`). This asks for your fingerprint,
    then adds the domain to the whitelist.
12. Subsequent requests to that domain show up as `Matched` with a pair
    inserted — your client now has access to that domain's IP addresses
    until you remove the domain from the whitelist.
13. You can also whitelist directly from the Domains tab: type
    `mullvad.net` and tap the `+` sign.

## Whitelist an IP address

14. Grant network permission to DNS Whitelist (Apps → DNS Whitelist →
    Permissions). You can now tap the **PTR** button to fetch the
    reverse pointer for an address, to help identify it.
15. In the IP Blocks tab, look at an IP address that is currently being
    blocked (→ the destination IP address). Tap **PTR**, then the
    `whitelist` button to add it to the list — for TCP, UDP, or both
    protocols on the commonly used ports.

## Switch servers (configs)

16. Create a new server in Settings → `Create` and switch to it. You
    should see an empty domains list.
17. You can create any number of servers with custom lists (for example:
    coding, release, mobile, …).

## Verify your download (before installing)

Every release ships three files for the artifacts: the APK itself, a
detached GPG signature (`*.asc`), and `SHA256SUMS.txt`. Verify all
three layers BEFORE installing — each catches a different failure, and
a torn or tampered download fails loudly here instead of on the
install screen (Android independently refuses APKs whose embedded
signature doesn't match their content — a corrupt download can never
become a running app).

All three checks run on the phone with F-Droid apps:

1. **Checksum** — Termux, in the Downloads folder:
   `sha256sum -c SHA256SUMS.txt` — every line must print OK.
2. **GPG signature** — OpenKeychain: open the downloaded `.asc` file →
   it asks which file the signature covers → pick the APK → expect
   **Good signature** from the release key, fingerprint
   `8B13 0785 37DF F101 65DC C3D2 5B90 1EC2 4131 10C6`.
3. **APK signature** — Termux: `pkg install apksigner`, then
   `apksigner verify --print-certs <the apk>` — the printed
   `Signer #1 certificate SHA-256 digest` must be
   `d2733ce2223bd17179b6e4c5e64a4f897489b30da781cc9e9ad6c97c59840be0`.

Any BAD/mismatch = **do not install — re-download** (a fresh browser
session, never a resumed one: resuming a download of a replaced file
produces a torn APK whose GPG and APK signatures both verify BAD,
which is exactly what the checks are for).

## Export logs

18. Settings → Export → **logs** saves a copy of the recent logs to your
    Downloads folder.
19. Settings → Export → **rulesets** exports a zip backup of all your
    servers (no logs).
20. Note: logs are signed by your screenlock by default (the signature
    changes if you delete and re-enroll your screenlock, or if you
    change devices).

## Export encrypted logs

21. With a new security key, set up a GPG keyset on it — OpenKeychain
    (Android) or gpg (Linux). Use P-384 for the Signature/Certify
    function and P-521 for the Decrypt/Authenticate functions.
22. Plug the key into your server phone and tap **scan YubiKey** — this
    automatically loads your public key material from the YubiKey
    (alternatively, paste a public key via **import public key**).
23. Tick **Encrypt log file** on.
24. Export logs again — they will be encrypted (`.asc`) files.
25. Open the log in OpenKeychain and decrypt it with your key.

## Export encrypted logs to a remote

26. If you have a git endpoint (GitHub, GitLab, or a personal git
    server), you can export state to it. Create a new repo and set the
    address in **remote git address** in Settings.
27. Tap **copy ssh key** to copy the SSH public key to your clipboard,
    and paste it into your authorized keys (on GitHub, add it as a
    **deploy key** at `github.com/<username>/<reponame>/settings/keys`).
28. Tap **Push → Logs** to push the encrypted logs to your remote git
    server (make sure DNS Whitelist has network permission).
29. You can now pull the repo onto any machine and decrypt the logs
    with your security key or private key
    (`gpg --decrypt <infile.asc> > outfile`).

Congratulations — you're now a pro DNS Whitelist user! Take the time to
explore and give feedback on
[the repo](https://github.com/planetaltitude/dnswhitelist).
