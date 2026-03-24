# CISA KEV Monitor

A Cloudflare Worker that watches the [CISA Known Exploited Vulnerabilities (KEV) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for new additions and fires an immediate alert to **Telegram and Slack** when a new entry hits two criteria simultaneously:

1. The vendor matches your watchlist
2. The CVSS base score is **CRITICAL (≥ 9.0)** according to NVD

CISA's KEV is the closest thing to a ground truth signal in vulnerability management — if CISA says it's being actively exploited, it's not theoretical. Pair that with a CRITICAL score and the remediation window compresses to hours, not days.

Full write-up: [joshuaburnie.com/kev-monitor.html](https://joshuaburnie.com/kev-monitor.html)

---

## Architecture

```
Cron Trigger (every 6h)
  │
  ├─ Fetch CISA KEV JSON (~1MB, ~1,200+ entries)
  │     └─ https://www.cisa.gov/.../known_exploited_vulnerabilities.json
  │
  ├─ Load seen CVE IDs from Workers KV
  │     └─ Delta: new entries only
  │
  ├─ Filter by vendor watchlist (case-insensitive substring match)
  │
  └─ For each watchlist match:
        └─ NVD API v2 → CVSS score (v3.1 → v3.0 → v2.0 precedence)
              ├─ CVSS ≥ 9.0  →  🔴 Telegram + Slack alert (same-day action)
              └─ CVSS < 9.0  →  Silent (logged only)

  └─ Persist all new CVE IDs to KV (mark as seen)
```

### Data sources

| Source | URL | Format |
|--------|-----|--------|
| CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON, updated daily |
| NVD CVE API v2 | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE-ID}` | JSON |

**Important:** The CISA KEV feed does not include CVSS scores. Scores come from a separate NVD API call per CVE. This is the two-hop join at the center of the pipeline.

---

## Alert format

**Telegram**
```
🔴 KEV + CRITICAL — Same-Day Action Required

CVE: CVE-2024-20399
Vendor: Cisco
Product: IOS XE Web UI
CVSS Score: 9.8 (CRITICAL)
Vulnerability: Cisco IOS XE Privilege Escalation Vulnerability
KEV Date Added: 2024-10-17
CISA Due Date: 2024-11-07

Required Action:
Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

NVD Entry · CISA KEV Catalog
```

**Slack** — Block Kit card with two-column field layout, CVE/CVSS/vendor/product/dates, and clickable NVD + CISA buttons posted to your configured channel.

---

## Setup

### Prerequisites

- [Cloudflare account](https://dash.cloudflare.com/sign-up) (free tier works)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/install-and-update/) (`npm install -g wrangler`)
- Telegram bot token (from [@BotFather](https://t.me/BotFather))
- Slack Incoming Webhook URL (from [api.slack.com/apps](https://api.slack.com/apps))
- [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (free, same-day approval)

---

### 1. Clone and install

```bash
git clone https://github.com/joshuaburnie/kev-monitor.git
cd kev-monitor
npm install
wrangler login
```

---

### 2. Create the KV namespace

```bash
npm run kv:create
```

Copy the output namespace ID and paste it into `wrangler.toml`:

```toml
[[kv_namespaces]]
binding = "KEV_KV"
id = "abc123..."   # ← paste here
```

---

### 3. Set secrets

```bash
wrangler secret put TELEGRAM_TOKEN     # Bot token from @BotFather
wrangler secret put TELEGRAM_CHAT_ID   # Chat ID (use @userinfobot to find it)
wrangler secret put NVD_API_KEY        # From nvd.nist.gov/developers
wrangler secret put SLACK_WEBHOOK_URL  # From api.slack.com/apps
```

---

### 4. Configure your watchlist

Edit `src/watchlist.js`. Each string is matched case-insensitively as a substring against the `vendorProject` field in the KEV catalog:

```javascript
export const VENDOR_WATCHLIST = [
  'cisco',
  'palo alto',
  'fortinet',
  'juniper',
  'ivanti',
  // add or remove as needed
];
```

Check the [live KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for the exact vendor names CISA uses if you need precision matching.

---

### 5. Deploy

```bash
npm run deploy
```

Wrangler will output the Worker URL (`https://kev-monitor.<your-subdomain>.workers.dev`).

---

### 6. Verify the bootstrap run

The first scheduled execution seeds the KV store with all existing KEV entries (~1,200+) without alerting — this is intentional. You're watching for *new* additions, not the full catalog history.

To confirm the seed happened:

```bash
wrangler kv key get --binding KEV_KV kev:seen --remote | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'{len(d)} CVEs seeded')"
```

---

### 7. Test the alert pipeline

```bash
curl -X POST https://kev-monitor.<your-subdomain>.workers.dev/test
```

Fires a test alert to both Telegram and Slack using a real Cisco CVE. Returns `202 Accepted` immediately.

---

### 8. Trigger manually

```bash
curl -X POST https://kev-monitor.<your-subdomain>.workers.dev/run
```

Runs the full monitor pipeline in the background. Check logs with `npm run tail`.

---

## Cron schedule

The Worker runs at `0 */6 * * *` — every 6 hours at 00:00, 06:00, 12:00, 18:00 UTC.

CISA typically publishes KEV additions during US business hours. A 6-hour poll interval keeps the maximum detection lag under half a day while staying well within Cloudflare's free tier cron limits.

To change the interval, update `wrangler.toml`:

```toml
[triggers]
crons = ["0 */4 * * *"]   # every 4 hours
```

---

## Monitoring logs

```bash
npm run tail
```

Sample output for a run with new additions:

```
[kev-monitor] Starting run
[kev-monitor] Catalog contains 1551 entries (version: 2026.03.20)
[kev-monitor] KV has 1547 seen CVE IDs
[kev-monitor] 4 new KEV entries since last run
[kev-monitor] 2 of 4 new entries match the watchlist
[kev-monitor] CVE-2024-20399 — CVSS 9.8 (v3.1)
[kev-monitor] CVE-2024-20399 — CVSS 9.8 (CRITICAL). Firing alert.
[kev-monitor] Alert sent for CVE-2024-20399
[kev-monitor] Slack alert sent for CVE-2024-20399
[kev-monitor] CVE-2024-20481 — CVSS 5.8 (v3.1)
[kev-monitor] CVE-2024-20481 — CVSS 5.8, below CRITICAL threshold (9.0). Silent.
[kev-monitor] KV updated — 1551 total seen CVEs
```

---

## Cost

| Resource | Details | Monthly Cost |
|----------|---------|-------------|
| Cloudflare Workers | 100k requests/day free | $0.00 |
| Cloudflare KV | Reads + writes within free tier | $0.00 |
| CISA KEV catalog | Public feed, no auth | $0.00 |
| NVD API key | Free from NIST | $0.00 |
| Telegram + Slack | Both free | $0.00 |
| **Total** | | **$0.00** |

---

## NVD API notes

With an API key, the NVD rate limit is 50 requests per 30 seconds. The Worker enforces 200ms between requests. In normal operation (3–10 new KEV entries per day) this is never an issue. The rate limit only becomes relevant if the seen set is cleared and the full catalog is reprocessed.

---

## KV data model

| Key | Value | Notes |
|-----|-------|-------|
| `kev:seen` | JSON array of CVE ID strings | Grows ~500 entries/year at CISA's cadence |

---

## Extending

**Daily digest:** Buffer non-critical watchlist matches in a second KV key (`kev:digest`) and flush via a separate `0 9 * * *` cron.

**Per-vendor thresholds:** Extend `src/watchlist.js` from strings to objects with per-vendor CVSS threshold overrides — useful for vendors like Ivanti and Citrix with high historical exploitation rates.

**Additional channels:** The `sendSlackAlert` function is a standard webhook POST — swap the URL for any compatible service (PagerDuty, Teams, Discord, etc.).


1. The vendor matches your watchlist
2. The CVSS base score is **CRITICAL (≥ 9.0)** according to NVD

CISA's KEV is the closest thing to a ground truth signal in vulnerability management — if CISA says it's being actively exploited, it's not theoretical. Pair that with a CRITICAL score and the remediation window compresses to hours, not days.

---

## Architecture

```
Cron Trigger (every 6h)
  │
  ├─ Fetch CISA KEV JSON (~1MB, ~1,200+ entries)
  │     └─ https://www.cisa.gov/.../known_exploited_vulnerabilities.json
  │
  ├─ Load seen CVE IDs from Workers KV
  │     └─ Delta: new entries only
  │
  ├─ Filter by vendor watchlist (case-insensitive substring match)
  │
  └─ For each watchlist match:
        └─ NVD API v2 → CVSS score (v3.1 → v3.0 → v2.0 precedence)
              ├─ CVSS ≥ 9.0  →  🔴 Telegram alert (same-day action)
              └─ CVSS < 9.0  →  Silent (logged only)

  └─ Persist all new CVE IDs to KV (mark as seen)
```

### Data sources

| Source | URL | Format |
|--------|-----|--------|
| CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | JSON, updated daily |
| NVD CVE API v2 | `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={CVE-ID}` | JSON |

**Important:** The CISA KEV feed does not include CVSS scores. Scores come from a separate NVD API call per CVE. This is the two-hop join at the center of the pipeline.

---

## Alert format

```
🔴 KEV + CRITICAL — Same-Day Action Required

CVE: CVE-2024-12345
Vendor: Cisco
Product: IOS XE Web UI
CVSS Score: 10.0 (CRITICAL)
Vulnerability: Cisco IOS XE Privilege Escalation Vulnerability
KEV Date Added: 2024-10-17
CISA Due Date: 2024-11-07

Required Action:
Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.

NVD Entry · CISA KEV Catalog
```

---

## Setup

### Prerequisites

- [Cloudflare account](https://dash.cloudflare.com/sign-up) (free tier works)
- [Wrangler CLI](https://developers.cloudflare.com/workers/wrangler/install-and-update/) (`npm install -g wrangler`)
- Telegram bot token (from [@BotFather](https://t.me/BotFather))
- [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (free, same-day approval)

---

### 1. Clone and install

```bash
git clone https://github.com/joshuaburnie/kev-monitor.git
cd kev-monitor
npm install
wrangler login
```

---

### 2. Create the KV namespace

```bash
npm run kv:create
```

Copy the output namespace ID and paste it into `wrangler.toml`:

```toml
[[kv_namespaces]]
binding = "KEV_KV"
id = "abc123..."   # ← paste here
```

---

### 3. Set secrets

```bash
wrangler secret put TELEGRAM_TOKEN     # Bot token from @BotFather
wrangler secret put TELEGRAM_CHAT_ID   # Chat/channel ID (use @userinfobot to find it)
wrangler secret put NVD_API_KEY        # From nvd.nist.gov/developers
```

---

### 4. Configure your watchlist

Edit `src/watchlist.js`. Each string is matched case-insensitively as a substring against the `vendorProject` field in the KEV catalog:

```javascript
export const VENDOR_WATCHLIST = [
  'cisco',
  'palo alto',
  'fortinet',
  'juniper',
  'ivanti',
  // add or remove as needed
];
```

Check the [live KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) for the exact vendor names CISA uses if you need precision matching.

---

### 5. Deploy

```bash
npm run deploy
```

Wrangler will output the Worker URL (`https://kev-monitor.<your-subdomain>.workers.dev`).

---

### 6. Verify the bootstrap run

The first scheduled execution seeds the KV store with all existing KEV entries (~1,200+) without alerting — this is intentional. You're watching for *new* additions, not the full catalog history.

To confirm the seed happened, check KV via the Cloudflare dashboard or:

```bash
wrangler kv key get --binding KEV_KV kev:seen | python3 -c "import sys,json; d=json.load(sys.stdin); print(f'{len(d)} CVEs seeded')"
```

---

### 7. Trigger manually (optional)

```bash
curl -X POST https://kev-monitor.<your-subdomain>.workers.dev/run
```

Returns `202 Accepted` immediately; the monitor runs in the background via `waitUntil`.

---

## Cron schedule

The Worker runs at `0 */6 * * *` — every 6 hours at 00:00, 06:00, 12:00, 18:00 UTC.

CISA typically publishes KEV additions during US business hours. A 6-hour poll interval keeps the maximum detection lag under half a day while staying well within Cloudflare's free tier cron limits.

To change the interval, update `wrangler.toml`:

```toml
[triggers]
crons = ["0 */4 * * *"]   # every 4 hours
```

---

## Monitoring logs

```bash
npm run tail
```

Sample output for a run with new additions:

```
[kev-monitor] Starting run
[kev-monitor] Catalog contains 1247 entries (version: 2024.10.17)
[kev-monitor] KV has 1243 seen CVE IDs
[kev-monitor] 4 new KEV entries since last run
[kev-monitor] 2 of 4 new entries match the watchlist
[kev-monitor] CVE-2024-20399 — CVSS 9.8 (v3.1)
[kev-monitor] CVE-2024-20399 — CVSS 9.8 (CRITICAL). Firing alert.
[kev-monitor] Alert sent for CVE-2024-20399
[kev-monitor] CVE-2024-20481 — CVSS 5.8 (v3.1)
[kev-monitor] CVE-2024-20481 — CVSS 5.8, below CRITICAL threshold (9.0). Silent.
[kev-monitor] KV updated — 1247 total seen CVEs
```

---

## NVD API notes

With an API key, the NVD rate limit is 50 requests per 30 seconds. The Worker enforces 200ms between requests, which caps throughput at 5 req/s — well within the limit even if your watchlist is broad.

Occasionally NVD doesn't have a CVE score yet (especially for recently published entries). The Worker logs these as `CVSS score unavailable` and skips the alert rather than silently dropping the entry. If the CVE later gets a score, it won't re-alert because it's already in the seen set. This is an acceptable trade-off for a polling-based architecture.

---

## KV data model

| Key | Value | Notes |
|-----|-------|-------|
| `kev:seen` | JSON array of CVE ID strings | Grows by ~5–15 entries/week |

The seen set will reach ~1,250 entries on first seed, growing at roughly CISA's addition cadence (~500/year historically). At ~14 bytes per CVE ID this stays well under KV's value size limits for years.

---

## Extending

**Add a daily digest:** Buffer non-critical watchlist matches in a second KV key (`kev:digest`) and flush via a separate `0 9 * * *` cron.

**Slack/webhook alerts:** Replace or augment `sendTelegramAlert` — the payload is just a fetch POST.

**Broader watchlist logic:** The `isWatchlisted` function can be extended to match on `product` field, specific CVE ID prefixes, or CVSS vector components (e.g., alert on `AV:N/AC:L` regardless of score).
