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

1. On the server phone, set a screen-lock PIN (Settings → Search → Device unlock → Screen lock).
2. Set a screen-lock fingerprint (Settings → Search → Device unlock →
   Fingerprint).
3. Connect the server phone to your upstream (cellular or Wi-Fi network).
4. Open your VPN app (Mullvad, Tailscale, etc.) and connect it.
5. Enroll your screenlock in the DNS Whitelist app (the **Enroll screen
   lock** button in Domains).
6. Check: in DNS Whitelist → Settings, make sure the daemon is enabled.
   Navigate to Logs and look for `UDP resolver listening on :5353`. This is a sign that daemon is healthy and ready to respond to queries.
7. Connect the client to the server physically: client ↔ USB-C/Ethernet dongle ↔
   Ethernet cable ↔ USB-C/Ethernet adapter or the client's Ethernet port.
8. Turn off any client VPNs and if your client has the DNS Whitelist app also installed, disable `Block off-tunnel DNS` in DNS Whitelist -> Settings (client VPNs obviously break observability of traffic flows for the server).
10. In the VPN Hotspot app, toggle Tethering → **Ethernet tethering** on.
   Immediately toggle the `eth0` toggle that appears above it — this routes tether
   traffic through the VPN egress. If you see `DUPLICATE_TETHER_REQUEST`, restart the server phone or unplug/replug the tether.
11. In VPN Hotspot, verify the client connected (you should see a
   **Clients (1)** icon). Verify that VPN Hotspot found a `tun` upstream
   in **Settings → Upstream network interface** AND **Settings → Fallback
   upstream interface** — set both, and re-verify after changing network
   interfaces. If you don't see a client, try re-plugging the Ethernet
   cable on the client side: that can trigger the client's
   DNS/network code to re-scan its interfaces and initiate DHCP. Note, by default Graphene uses per-connection mac addresses which may appear
   as multiple clients in VPN Hotspot, however, only one should have active traffic at a time (you can also toggle Graphene on the client to use per-link mac
   addresses which avoid this problem).
12. Return to DNS Whitelist and verify that you now see client DNS
    requests in the logs. You don't have any domains whitelisted yet, so
    everything should be blocked. You can see the raw IP blocks as well
    (`Raw block:`).

## Whitelist a domain

11. Find one of the domains being blocked in the Logs and tap the small
    text to the right (`whitelist`). This will ask for your fingerprint 
    to add the domain to the whitelist.
12. Subsequent requests to that domain show up as `Matched` with `Pair
    inserted` — your client now has access to that domain's IP addresses
    until you remove the domain from the whitelist.
14. You can also whitelist directly from the Domains tab: type
    `mullvad.net` and tap the `+` sign, for example, and load it from your
    client device. The IP/server information displayed on your client
    should match that on your server.

## Whitelist an IP address

14. Grant network permission to DNS Whitelist (Apps → DNS Whitelist →
    Permissions). You can now tap the **PTR** button to fetch the
    reverse pointer for an address, to help identify it.
15. In the IP Blocks tab, look at an IP address that is currently being
    blocked (→ the destination IP address). Tap **PTR**, then the
    `whitelist` button to add it to the list — for TCP, UDP, or both
    protocols on the commonly used ports.
16. You can also whitelist CIDR blocks. Whitelisting DNS entries is preferred due to simplicity and robustness to change, but IP addresses/blocks are occasionally necessary for streaming/voice applications.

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

21. With a new security key, set up a GPG keyset on it using Open Keychain
    (Android) or gpg (Linux). On Open Keychain, plug in the key, open Open Keychain
    and click Manage Keys -> Security Token -> New key. Use P-384 for the Signature/Certify
    function and P-521 for the Decrypt/Authenticate functions.
23. Plug the key into your server phone and tap **scan YubiKey** — this
    automatically loads your public key material from the YubiKey
    (alternatively, paste a public key via **import public key**).
24. Tick **Encrypt log file** on.
25. Export logs again — they will be encrypted (`.asc`) files.
26. Open the log in OpenKeychain and decrypt it with your key.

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

## Cleaning up and safest defaults.
1. Turn off Network permissions for DNS whitelist (Settings -> Apps -> DNS Whitelist -> Permissions) unless actively querying PTRs/exporting logs. The app works fine without it (an internal router).
2. Enable daemon on and start at boot in Settings.
3. Disable USB connectivity in settings (prefer either Ethernet or Wifi links).
4. Enable AP isolated unless you need P2P client applications connecting on your LAN.
5. Keep `Block off-tunnel DNS` enabled unless you need to connect to your upstream without a VPN (this provides slightly stronger tunnel lockdown re: connectivity checks than even most VPN apps).

Congratulations — you're now a pro DNS Whitelist user! Take the time to
explore the router and give feedback on
[the repo](https://github.com/planetaltitude/dnswhitelist). More complicated whitelisting scenarios can be tested by clients running the companion DNS Redteam app or linux integration tests.
