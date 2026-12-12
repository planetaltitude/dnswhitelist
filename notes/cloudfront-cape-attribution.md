# The "random cloudfront lookups" — Cape Matrix telemetry (attributed)

## The pattern

Two CloudFront distribution hostnames, queried in **pairs (A + HTTPS
record)** every **~2 minutes** for hours at a stretch — machine-like
background polling, not human browsing:

- `d34u8crftukxnk.cloudfront.net` — S3-backed (403 names
  `bucket-region: us-east-1`), private bucket
- `d3sgwufxwzcams.cloudfront.net` — behind an AWS ELB
  (`server: awselb/2.0`)

Seen across every tether subnet generation (10.22.x, 10.56.x,
172.20.156.x, 172.20.57.x — always the tethered client phone; the
daemon never sees the gateway's own DNS). Present on the rooted
phone (via tether logs), absent on the main phone.

## Attribution (three independent sources agree)

1. **PCAPdroid on the client**: the lookups resolve to **Cape**
   addresses — Cape (capeprivacy.com) proxy endpoints.
2. **Installed APK strings** (`co.cape.matrix`, Cape Matrix
   v1.49.0, installed 2026-09-24):
   ```
   https://d3sgwufxwzcams.cloudfront.net/v1/logs
   https://d3sgwufxwzcams.cloudfront.net/growthbook-proxy
   ```
   + `TELEMETRY`, `OpenTelemetrySdk{tracerProvider=`,
   `GrowthBookCredentials(clientKey=`. The ~2-min pairs = the
   OpenTelemetry log exporter + GrowthBook feature-flag poller.
3. **GitHub**: `capeprivacy` is a verified org (capeprivacy.com) —
   first-party privacy/AI-infrastructure product, not ad-tech.

## Verdict

First-party telemetry/feature-flag polls from **Cape Matrix** (the
user's own installed app), NOT third-party ad-tech, NOT an attack.
"Not on mainphone" = the app isn't installed there. The whitelist
gate has **blocked it all along** (never whitelisted → tail REJECT).

## Reusable technique

1. PCAPdroid (no-root, per-UID) on the asking device → resolves the
   name to a service family
2. `strings /data/app/<pkg>/base.apk | grep cloudfront` → names the
   exact endpoints + purpose (`/v1/logs`, `growthbook-proxy`)
3. GitHub/org check → product identity

The A+HTTPS pair cadence is the resolver fingerprint of an app
fetching both address and HTTPS/ALPN records on a timer — a
background config/telemetry poll, never human browsing.
