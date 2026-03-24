/**
 * CISA KEV Monitor — Cloudflare Worker
 *
 * Polls the CISA Known Exploited Vulnerabilities catalog every 6 hours.
 * New entries matching the vendor watchlist are enriched with CVSS scores
 * via the NVD API. KEV + CRITICAL (CVSS ≥ 9.0) fires an immediate Telegram alert.
 *
 * Required secrets (set via `wrangler secret put`):
 *   TELEGRAM_TOKEN    — Bot token from @BotFather
 *   TELEGRAM_CHAT_ID  — Target chat/channel ID
 *   NVD_API_KEY       — NVD API key (https://nvd.nist.gov/developers/request-an-api-key)
 *   SLACK_WEBHOOK_URL — Incoming Webhook URL for #cisa-kev channel
 */

import { VENDOR_WATCHLIST } from './watchlist.js';

// ─── Constants ───────────────────────────────────────────────────────────────

const CISA_KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NVD_CVE_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

const CVSS_CRITICAL_THRESHOLD = 9.0;

// With an NVD API key the limit is 50 req/30s.
// 200ms between requests keeps us well under that ceiling.
const NVD_REQUEST_DELAY_MS = 200;

const KV_SEEN_KEY = 'kev:seen';

// ─── Entry points ─────────────────────────────────────────────────────────────

export default {
  // Scheduled trigger — fires every 6 hours (configured in wrangler.toml)
  async scheduled(event, env, ctx) {
    ctx.waitUntil(runMonitor(env));
  },

  // HTTP handler — manual trigger, test alert, and health check
  async fetch(request, env, ctx) {
    const { pathname } = new URL(request.url);

    if (pathname === '/run') {
      ctx.waitUntil(runMonitor(env));
      return new Response('KEV monitor triggered\n', { status: 202 });
    }

    if (pathname === '/test') {
      const testVuln = {
        cveID: 'CVE-2024-20399',
        vendorProject: 'Cisco',
        product: 'IOS XE Web UI',
        vulnerabilityName: 'Cisco IOS XE Web UI Privilege Escalation Vulnerability',
        dateAdded: '2024-10-17',
        dueDate: '2024-11-07',
        requiredAction: 'Apply mitigations per vendor instructions or discontinue use of the product if mitigations are unavailable.',
        knownRansomwareCampaignUse: 'Unknown',
      };
      const testCvss = 9.8;
      ctx.waitUntil(Promise.all([
        sendTelegramAlert(testVuln, testCvss, env),
        sendSlackAlert(testVuln, testCvss, env),
      ]));
      return new Response('Test alert fired — check Telegram and Slack\n', { status: 202 });
    }

    return new Response('KEV Monitor is running.\n', { status: 200 });
  },
};

// ─── Core pipeline ────────────────────────────────────────────────────────────

async function runMonitor(env) {
  log('Starting run');

  // 1. Fetch the full CISA KEV catalog (~1MB JSON)
  const kevData = await fetchKEVCatalog();
  if (!kevData) {
    log('ERROR: Failed to fetch KEV catalog — aborting');
    return;
  }

  const totalEntries = kevData.vulnerabilities.length;
  log(`Catalog contains ${totalEntries} entries (version: ${kevData.catalogVersion})`);

  // 2. Load the set of CVE IDs we have already processed
  const seenRaw = await env.KEV_KV.get(KV_SEEN_KEY);
  const seen = new Set(seenRaw ? JSON.parse(seenRaw) : []);
  log(`KV has ${seen.size} seen CVE IDs`);

  // 3. Bootstrap guard — on first run, seed KV with the full existing catalog
  //    and exit without alerting. Alerts should only fire for *new* additions.
  if (seen.size === 0 && totalEntries > 0) {
    log(`First run detected — seeding KV with ${totalEntries} existing CVEs. No alerts will fire.`);
    const allIds = kevData.vulnerabilities.map((v) => v.cveID);
    await env.KEV_KV.put(KV_SEEN_KEY, JSON.stringify(allIds));
    log('Seed complete. Future runs will alert on new additions only.');
    return;
  }

  // 4. Identify new entries (delta since last run)
  const newEntries = kevData.vulnerabilities.filter((v) => !seen.has(v.cveID));
  log(`${newEntries.length} new KEV entries since last run`);

  if (newEntries.length === 0) {
    log('Nothing new — exiting');
    return;
  }

  // 5. Filter new entries against the vendor watchlist
  const watchlistMatches = newEntries.filter((v) => isWatchlisted(v.vendorProject));
  log(`${watchlistMatches.length} of ${newEntries.length} new entries match the watchlist`);

  // 6. For each watchlist match, enrich with CVSS score and alert if CRITICAL
  for (const vuln of watchlistMatches) {
    const cvss = await fetchCVSS(vuln.cveID, env.NVD_API_KEY);
    await sleep(NVD_REQUEST_DELAY_MS);

    if (cvss === null) {
      log(`${vuln.cveID} — CVSS score unavailable from NVD. Silent.`);
      continue;
    }

    if (cvss >= CVSS_CRITICAL_THRESHOLD) {
      log(`${vuln.cveID} — CVSS ${cvss} (CRITICAL). Firing alert.`);
      await Promise.all([
        sendTelegramAlert(vuln, cvss, env),
        sendSlackAlert(vuln, cvss, env),
      ]);
    } else {
      log(`${vuln.cveID} — CVSS ${cvss}, below CRITICAL threshold (${CVSS_CRITICAL_THRESHOLD}). Silent.`);
    }
  }

  // 7. Mark all new entries as seen, regardless of watchlist/score
  const updatedSeen = [...seen, ...newEntries.map((v) => v.cveID)];
  await env.KEV_KV.put(KV_SEEN_KEY, JSON.stringify(updatedSeen));
  log(`KV updated — ${updatedSeen.length} total seen CVEs`);
}

// ─── Watchlist matching ───────────────────────────────────────────────────────

function isWatchlisted(vendorProject) {
  const lower = (vendorProject ?? '').toLowerCase();
  return VENDOR_WATCHLIST.some((entry) => lower.includes(entry.toLowerCase()));
}

// ─── CISA KEV fetch ───────────────────────────────────────────────────────────

async function fetchKEVCatalog() {
  try {
    const res = await fetch(CISA_KEV_URL, {
      headers: { 'User-Agent': 'kev-monitor/1.0' },
      cf: { cacheTtl: 300 }, // Cache at Cloudflare edge for 5 min
    });
    if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);
    return await res.json();
  } catch (err) {
    log(`ERROR fetching KEV catalog: ${err.message}`);
    return null;
  }
}

// ─── NVD CVSS enrichment ──────────────────────────────────────────────────────

async function fetchCVSS(cveId, apiKey) {
  try {
    const url = `${NVD_CVE_URL}?cveId=${encodeURIComponent(cveId)}`;
    const res = await fetch(url, {
      headers: {
        apiKey: apiKey,
        'User-Agent': 'kev-monitor/1.0',
      },
    });

    if (res.status === 404) return null; // CVE not yet in NVD
    if (!res.ok) throw new Error(`HTTP ${res.status} ${res.statusText}`);

    const data = await res.json();
    const cve = data?.vulnerabilities?.[0]?.cve;
    if (!cve) return null;

    // Prefer CVSSv3.1 → v3.0 → v2.0 (in that order)
    const v31 = cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore;
    const v30 = cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore;
    const v2 = cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore;

    const score = v31 ?? v30 ?? v2 ?? null;

    if (score !== null) {
      const version = v31 ? 'v3.1' : v30 ? 'v3.0' : 'v2.0';
      log(`${cveId} — CVSS ${score} (${version})`);
    }

    return score;
  } catch (err) {
    log(`ERROR fetching CVSS for ${cveId}: ${err.message}`);
    return null;
  }
}

// ─── Telegram alerting ────────────────────────────────────────────────────────

async function sendTelegramAlert(vuln, cvss, env) {
  const ransomwareLine =
    vuln.knownRansomwareCampaignUse && vuln.knownRansomwareCampaignUse !== 'Unknown'
      ? `\n⚠️ *Ransomware Use:* ${esc(vuln.knownRansomwareCampaignUse)}`
      : '';

  const band = cvss >= 9.5 ? '10\\.0–9\\.5 CRITICAL' : 'CRITICAL';
  const cvssStr = String(cvss).replace('.', '\\.');

  const message = [
    `🔴 *KEV \\+ CRITICAL — Same\\-Day Action Required*`,
    ``,
    `*CVE:* \`${vuln.cveID}\``,
    `*Vendor:* ${esc(vuln.vendorProject)}`,
    `*Product:* ${esc(vuln.product)}`,
    `*CVSS Score:* ${cvssStr} \\(${band}\\)`,
    `*Vulnerability:* ${esc(vuln.vulnerabilityName)}`,
    `*KEV Date Added:* ${esc(vuln.dateAdded)}`,
    `*CISA Due Date:* ${esc(vuln.dueDate)}`,
    ransomwareLine,
    ``,
    `*Required Action:*`,
    esc(vuln.requiredAction),
    ``,
    `[NVD Entry](https://nvd\\.nist\\.gov/vuln/detail/${vuln.cveID}) · [CISA KEV Catalog](https://www\\.cisa\\.gov/known\\-exploited\\-vulnerabilities\\-catalog)`,
  ]
    .filter((l) => l !== undefined)
    .join('\n');

  try {
    const res = await fetch(
      `https://api.telegram.org/bot${env.TELEGRAM_TOKEN}/sendMessage`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          chat_id: env.TELEGRAM_CHAT_ID,
          text: message,
          parse_mode: 'MarkdownV2',
          disable_web_page_preview: true,
        }),
      }
    );

    if (!res.ok) {
      const body = await res.text();
      log(`ERROR sending Telegram alert for ${vuln.cveID}: ${res.status} — ${body}`);
    } else {
      log(`Alert sent for ${vuln.cveID}`);
    }
  } catch (err) {
    log(`ERROR sending Telegram alert for ${vuln.cveID}: ${err.message}`);
  }
}

// ─── Slack alerting ───────────────────────────────────────────────────────────

async function sendSlackAlert(vuln, cvss, env) {
  if (!env.SLACK_WEBHOOK_URL) return;

  const ransomwareField = vuln.knownRansomwareCampaignUse && vuln.knownRansomwareCampaignUse !== 'Unknown'
    ? `\n⚠️ *Ransomware Use:* ${vuln.knownRansomwareCampaignUse}`
    : '';

  const payload = {
    blocks: [
      {
        type: 'header',
        text: { type: 'plain_text', text: '🔴 KEV + CRITICAL — Same-Day Action Required', emoji: true },
      },
      {
        type: 'section',
        fields: [
          { type: 'mrkdwn', text: `*CVE:*\n\`${vuln.cveID}\`` },
          { type: 'mrkdwn', text: `*CVSS Score:*\n${cvss} (CRITICAL)` },
          { type: 'mrkdwn', text: `*Vendor:*\n${vuln.vendorProject}` },
          { type: 'mrkdwn', text: `*Product:*\n${vuln.product}` },
          { type: 'mrkdwn', text: `*KEV Date Added:*\n${vuln.dateAdded}` },
          { type: 'mrkdwn', text: `*CISA Due Date:*\n${vuln.dueDate}` },
        ],
      },
      {
        type: 'section',
        text: { type: 'mrkdwn', text: `*Vulnerability:*\n${vuln.vulnerabilityName}${ransomwareField}` },
      },
      {
        type: 'section',
        text: { type: 'mrkdwn', text: `*Required Action:*\n${vuln.requiredAction}` },
      },
      {
        type: 'actions',
        elements: [
          {
            type: 'button',
            text: { type: 'plain_text', text: 'View on NVD', emoji: true },
            url: `https://nvd.nist.gov/vuln/detail/${vuln.cveID}`,
          },
          {
            type: 'button',
            text: { type: 'plain_text', text: 'CISA KEV Catalog', emoji: true },
            url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
          },
        ],
      },
    ],
  };

  try {
    const res = await fetch(env.SLACK_WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

    if (!res.ok) {
      const body = await res.text();
      log(`ERROR sending Slack alert for ${vuln.cveID}: ${res.status} — ${body}`);
    } else {
      log(`Slack alert sent for ${vuln.cveID}`);
    }
  } catch (err) {
    log(`ERROR sending Slack alert for ${vuln.cveID}: ${err.message}`);
  }
}

// Escape MarkdownV2 special characters for Telegram
function esc(text) {
  if (!text) return '';
  return text.replace(/([_*[\]()~`>#+\-=|{}.!\\])/g, '\\$1');
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function log(msg) {
  console.log(`[kev-monitor] ${msg}`);
}
