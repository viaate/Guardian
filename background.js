// Guardian service worker: stats, notifications, the close-tab rescue,
// and the reported-scam blocklist (local copies of the OpenPhish and URLhaus
// feeds).

importScripts(
  "data/strings.js", "data/allowlist.js", "data/ad-networks.js", "data/page-key.js",
  "data/feed-config.js"
);

// A trusted HOST is never blocked as a whole, even if it appears in a threat
// feed. Phishing is often hosted ON a legitimate platform (a page inside
// github.com, a form on docs.google.com), so the feed contains that
// platform's hostname. Blocking the whole domain would flag every real link
// and email from it. What a trusted host CAN have is individual listed PAGES:
// see guardianPageKey in data/page-key.js.
function bgIsAllowlisted(host) {
  // A trailing dot is the same host (see guardianIsAllowlisted).
  host = (host || "").toLowerCase().replace(/\.$/, "");
  if (!host) return false;
  if (
    typeof GUARDIAN_ALLOWLIST !== "undefined" &&
    GUARDIAN_ALLOWLIST.some((d) => host === d || host.endsWith("." + d))
  ) {
    return true;
  }
  return (
    typeof GUARDIAN_ALLOWLIST_SUFFIXES !== "undefined" &&
    GUARDIAN_ALLOWLIST_SUFFIXES.some((s) => host.endsWith(s))
  );
}

// Hosts where a report, a feed entry or a dismissal may only ever name ONE
// PAGE, never the whole site: trusted hosts, and hosts where one hostname
// fronts many unrelated people (shorteners, file hosting). Reporting one
// phishing Google Form must not put a warning on every Google Doc, and saying
// "this is not a scam" about one bucket on storage.googleapis.com must not
// quiet the warning on every other bucket there.
//
// The rule and the page key itself (guardianPageKey) live in data/page-key.js,
// shared with the page scanner and the popup. The worker used to keep its own
// copy, and the copies disagreed about dismissals.
function bgPageScopedHost(host) {
  return guardianPageScopedHost(host, bgIsAllowlisted);
}

// The page key for `url`, but only when that address really is on `host`.
// A popup request names both, and a key for some other host would be a
// decision about a page nobody was looking at.
function bgPageKeyOn(host, url) {
  return url && guardianHostOf(url) === host ? guardianPageKey(url) : "";
}

// Every stored form that names that page (see guardianPageKeysFor), under the
// same condition. A stored report, feed page or dismissal covers the page if
// it equals any of them.
function bgPageKeysOn(host, url) {
  return url && guardianHostOf(url) === host ? guardianPageKeysFor(url) : [];
}

// "evil.com." is evil.com: the trailing dot of a fully qualified name. Every
// address and hostname the worker matches or stores goes through these, so
// one spelling never slips past an entry written in the other. It used to be
// handled piecemeal: a report made on the dotted address stored the dot, and
// once the matching side learned to drop it, that report stopped working.
function bgBareHost(h) {
  return String(h || "").toLowerCase().replace(/\.$/, "");
}

function bgBareUrl(href) {
  try {
    const u = new URL(href);
    if (u.hostname.endsWith(".")) {
      u.hostname = u.hostname.slice(0, -1);
      return u.href;
    }
  } catch (e) {
    // not an address: returned as it was
  }
  return String(href || "");
}

// A stored report or decision, in today's spelling: a page entry as its page
// key (no trailing dot), a site entry as its bare hostname. Entries written by
// earlier versions are read through this, so they keep working.
function bgNormEntry(d) {
  const e = String(d || "");
  if (e.includes("://")) return guardianPageKey(e) || e;
  return bgBareHost(e);
}

// ---------------------------------------------------------------------------
// Blocklist tier. Content heuristics catch the loud scams; this catches the
// quiet, professional-looking phishing pages that have already been reported
// by security researchers. The feeds are downloaded to this machine every few
// hours and checked locally: visited URLs never leave the computer.
// ---------------------------------------------------------------------------

// Each feed has a stable id. Cached data and the status record are keyed by
// that id, never by the download address: the URLhaus address now contains a
// secret key, and anything keyed by it would copy the key into storage.
const FEEDS = [
  {
    // OpenPhish public feed (free ~300-URL phishing sample, refreshed several
    // times a day; openphish.com/feed.txt redirects here). The full feed is
    // commercial; PhishTank's free keyed database is the planned next source
    // (see TODO.md).
    id: "openphish",
    format: "text",
    url: () =>
      "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
  },
  {
    // URLhaus by abuse.ch: malware download addresses. The old keyless
    // address (/downloads/text_online/) now answers HTTP 410; since October
    // 2026 the export needs a free Auth-Key placed in the path, and comes as
    // CSV. With no key there is no address at all, and no request is made.
    id: "urlhaus",
    format: "urlhaus-csv",
    url: () => {
      const key = bgUrlhausKey();
      return key
        ? "https://urlhaus-api.abuse.ch/v2/files/exports/" + key + "/recent.csv"
        : "";
    }
  }
];
const FEED_IDS = FEEDS.map((f) => f.id);
const FEED_REFRESH_MINUTES = 6 * 60;

// Feed data older than this is not used at all. A phishing page lives for
// hours to days; a two-week-old list mostly names domains that have since
// been taken down and RE-REGISTERED by someone else, and a stale entry that
// warns on a new, innocent owner is the false positive Guardian exists to
// avoid. Before this, an install whose feed broke kept September's list
// forever, with nothing visible to anyone.
const FEED_MAX_AGE_DAYS = 14;
const FEED_MAX_AGE_MS = FEED_MAX_AGE_DAYS * 24 * 60 * 60 * 1000;

// Download addresses used by 1.1.x and earlier, which keyed feedCache by
// address. Mapped to the stable ids so an existing install keeps its data
// (subject to the same age limit as everything else).
const LEGACY_FEED_KEYS = {
  "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt":
    "openphish",
  "https://urlhaus.abuse.ch/downloads/text_online/": "urlhaus"
};

// The URLhaus key from data/feed-config.js, or "" when there is none. Only a
// plain token is accepted: it is pasted into a URL path, and anything with a
// slash or a "?" in it would quietly fetch some other address.
function bgUrlhausKey() {
  const k =
    typeof GUARDIAN_URLHAUS_AUTH_KEY === "string" ? GUARDIAN_URLHAUS_AUTH_KEY.trim() : "";
  return /^[A-Za-z0-9_-]{8,200}$/.test(k) ? k : "";
}

// Error text goes into storage, where the popup can show it to whoever is
// helping. The key must never be in it: a fetch error can quote the address.
function bgRedactKey(text) {
  let s = String(text == null ? "" : text);
  const key = bgUrlhausKey();
  if (key) s = s.split(key).join("<key>").split(encodeURIComponent(key)).join("<key>");
  return s.slice(0, 120);
}

function bgFeedFresh(at, now) {
  return typeof at === "number" && at > 0 && (now || Date.now()) - at <= FEED_MAX_AGE_MS;
}

// Bring a stored feedCache to the current shape: keyed by feed id only.
// Legacy address keys are renamed (keeping whichever copy is newer), and any
// key that is not a known feed is dropped, so nothing unknown - and nothing
// with a key in its name - is ever unioned into the blocklist.
// Feed caches written before 1.2.0 stored a listed link on a shared host with
// its query cut off: "https://pastebin.com/raw.php?i=AbCd1234" was kept as
// "https://pastebin.com/raw.php" and then matched every paste. A stored entry
// cannot say whether a query was dropped, so an older cache loses its links on
// shared hosts; the next successful refresh brings them back in exact form.
// Hostnames and links on ordinary hosts are kept.
const FEED_CACHE_VERSION = 2;

// The same rule for the single-blob format 1.0.0 stored (blocklistUrls), which
// an install upgrading straight from 1.0.0 still reads until a feed succeeds.
function bgPre12LinkUsable(u) {
  return !!u && !guardianHostOnList(guardianHostOf(u), GUARDIAN_PATH_MATCH_HOSTS);
}

function bgMigrateFeedCache(stored) {
  const out = {};
  for (const [k, v] of Object.entries(stored || {})) {
    const id = FEED_IDS.includes(k) ? k : LEGACY_FEED_KEYS[k];
    if (!id || !v || typeof v !== "object") continue;
    let urls = Array.isArray(v.urls) ? v.urls : [];
    if (v.v !== FEED_CACHE_VERSION) {
      urls = urls.filter((u) => !guardianHostOnList(guardianHostOf(u), GUARDIAN_PATH_MATCH_HOSTS));
    }
    const entry = {
      hosts: Array.isArray(v.hosts) ? v.hosts : [],
      urls,
      pages: Array.isArray(v.pages) ? v.pages : [],
      at: typeof v.at === "number" ? v.at : 0,
      v: FEED_CACHE_VERSION
    };
    if (!out[id] || entry.at > out[id].at) out[id] = entry;
  }
  return out;
}

// Canonical form of a URL for path-level matching: origin + path, lowercased,
// no query, no fragment, no trailing slash.
function guardianNormalizeUrl(href) {
  try {
    const u = new URL(href);
    // Only the ORIGIN is lowercased. URL paths are case-sensitive, and short
    // links depend on that: bit.ly/AbC123 and bit.ly/abc123 are different
    // links, and folding them together let one reported link implicate an
    // unrelated one on the same shortener.
    return u.origin.toLowerCase() + u.pathname.replace(/\/+$/, "");
  } catch {
    return "";
  }
}

// A reserved .test host (RFC 6761: can never be a real website) used only
// by the local demo page test-pages/reported-scam-site.html to show the
// blocklist tier safely. Always treated as blocked; harmless in production.
const DEMO_BLOCKED_HOST = "guardian-demo-blocked-site.test";

// Hosts where one hostname fronts many unrelated tenants (shorteners, but also
// raw.githubusercontent.com and friends) live in GUARDIAN_PATH_MATCH_HOSTS in
// data/ad-networks.js and are matched by full URL path, never by hostname.

let blockedHosts = null; // Set of hostnames (from the feeds)
let blockedUrls = null; // Set of normalized full URLs (shortener links)
let trustedPages = null; // Set of page keys on trusted hosts (from the feeds)
let userBlocked = null; // Set of hostnames AND page keys the person reported
// When the oldest feed data in memory passes FEED_MAX_AGE_DAYS. The worker
// rarely lives that long, but if it does, the old data must not outlive its
// welcome just because nothing reloaded it.
let blocklistFreshUntil = 0;

// Union the usable feed data: known ids only, last success within
// FEED_MAX_AGE_DAYS only.
function bgUnionFeeds(cache, now) {
  const hosts = new Set();
  const urls = new Set();
  const pages = new Set();
  let freshUntil = Infinity;
  for (const id of FEED_IDS) {
    const c = cache[id];
    if (!c || !bgFeedFresh(c.at, now)) continue;
    for (const h of c.hosts) if (h) hosts.add(h);
    for (const u of c.urls) if (u) urls.add(u);
    for (const p of c.pages) if (p) pages.add(p);
    freshUntil = Math.min(freshUntil, c.at + FEED_MAX_AGE_MS);
  }
  return { hosts, urls, pages, freshUntil };
}

function bgInstallBlocklist(union) {
  blockedHosts = union.hosts;
  blockedHosts.add(DEMO_BLOCKED_HOST);
  blockedUrls = union.urls;
  trustedPages = union.pages;
  blocklistFreshUntil = union.freshUntil;
}

async function loadBlocklist() {
  // refreshBlocklist() fills the feed sets but not userBlocked, so guard on
  // all of them; a check arriving right after a feed refresh would otherwise
  // hit userBlocked.has() while userBlocked is still null.
  const now = Date.now();
  if (blockedHosts && blockedUrls && trustedPages && userBlocked && now < blocklistFreshUntil) {
    return;
  }
  const { feedCache, blocklistHosts, blocklistUrls, blocklistUpdated, guardianUserBlocklist } =
    await chrome.storage.local.get([
      "feedCache",
      "blocklistHosts",
      "blocklistUrls",
      "blocklistUpdated",
      "guardianUserBlocklist"
    ]);
  if (!blockedHosts || !blockedUrls || !trustedPages || now >= blocklistFreshUntil) {
    const cache = bgMigrateFeedCache(feedCache);
    const union = bgUnionFeeds(cache, now);
    // blocklistHosts/blocklistUrls are the old single-blob format from before
    // feeds were cached separately. Used only by an install that has never
    // had a per-feed cache, because only there does blocklistUpdated still
    // describe the blob; on any later install it describes the cache, and an
    // ancient blob would ride on a fresh date. Same age limit as the feeds.
    if (Object.keys(cache).length === 0 && bgFeedFresh(blocklistUpdated, now)) {
      for (const h of blocklistHosts || []) if (h) union.hosts.add(h);
      for (const u of blocklistUrls || []) if (bgPre12LinkUsable(u)) union.urls.add(u);
      union.freshUntil = Math.min(union.freshUntil, blocklistUpdated + FEED_MAX_AGE_MS);
    }
    bgInstallBlocklist(union);
  }
  if (!userBlocked) userBlocked = new Set((guardianUserBlocklist || []).map(bgNormEntry));
}

// Is this page/link on the blocklist? Multi-tenant hosts match by full path;
// everything else matches by hostname. The person's own reported sites
// count too.
//
// The path-match test is a SUFFIX match, not a Set lookup: the feed lists
// raw.githubusercontent.com and gist.githubusercontent.com, and both must
// resolve to the githubusercontent.com entry. Before this, a hostname lookup
// missed the subdomain forms and the whole host was blocked wholesale.
// Returns WHO blocked this: "you" if the person reported it themselves,
// "feed" if it came from a public threat feed, "" if it is not blocked.
// The difference matters to what Guardian then says out loud: telling someone
// "security researchers reported this" about a site THEY reported five minutes
// ago is simply untrue.
async function blockSource(href, hostname) {
  await loadBlocklist();
  // "evil.com." is evil.com, for every kind of entry below.
  href = bgBareUrl(href);
  const host = bgBareHost(hostname || guardianHostOf(href));
  if (!host) return "";
  // The page key only counts when it describes the host being asked about (a
  // local demo page may pass a different hostname than its own address).
  const pageKey = bgPageKeyOn(host, href);
  const pageKeys = bgPageKeysOn(host, href);
  const pageScoped = bgPageScopedHost(host);

  // The person's OWN report is checked first. Their explicit decision
  // outranks our defaults, and it is reversible from the popup. An exact page
  // they reported counts on any host. A whole-site report counts by suffix
  // (reporting example.com covers login.example.com) - but never on a trusted
  // or shared host, where a site-wide report would be its own false positive:
  // reporting one phishing Google Form must not warn on every Google Doc.
  if (pageKeys.some((k) => userBlocked.has(k))) return "you";
  if (!pageScoped) {
    const reportedHosts = [...userBlocked].filter((d) => !d.includes("://"));
    if (guardianHostOnList(host, reportedHosts)) return "you";
  }

  // A trusted host is only ever blocked page by page: an entry for this exact
  // address, or one listed without a query for this page (see
  // guardianPageKeysFor), never the site.
  if (bgIsAllowlisted(host)) return pageKeys.some((k) => trustedPages.has(k)) ? "feed" : "";
  // A shared host matches an entry for this exact page (one listed with its
  // query, such as mediafire.com/?k3j2h1x9q), or an entry for this path (one
  // listed without a query, which then also matches the same link carrying
  // tracking parameters). Never a bare homepage: an entry for the homepage is
  // the whole site, and a feed cache written before 1.2.x may still hold one.
  if (guardianHostOnList(host, GUARDIAN_PATH_MATCH_HOSTS)) {
    if (pageKey && blockedUrls.has(pageKey)) return "feed";
    const norm = guardianNormalizeUrl(href);
    return norm && norm !== bgOriginOf(href) && blockedUrls.has(norm) ? "feed" : "";
  }
  return blockedHosts.has(host) ? "feed" : "";
}

function bgOriginOf(href) {
  try {
    return new URL(href).origin.toLowerCase();
  } catch {
    return "";
  }
}

async function isBlocked(href, hostname) {
  return !!(await blockSource(href, hostname));
}

function guardianHostOf(href) {
  try {
    return new URL(href).hostname.toLowerCase();
  } catch {
    return "";
  }
}

// Record one feed URL as a blocked hostname, a blocked full path, or (on a
// trusted host) one blocked page.
function ingestFeedUrl(raw, hosts, urls, pages) {
  raw = bgBareUrl(raw);
  let host;
  try {
    host = new URL(raw).hostname.toLowerCase();
  } catch {
    return; // skip malformed feed lines
  }
  // Never blocklist a trusted domain that merely HOSTS a reported page
  // (github.com/evil, docs.google.com/evil): that would flag the whole
  // legitimate platform. Keep that ONE page instead, matched exactly, so the
  // phishing form is still caught and the platform's other pages are not.
  // A bare homepage gives an empty key and is dropped: it would be the whole
  // site again.
  //
  // Kept without the parameters that never name a page (see
  // guardianPageKeyCore), so the listed form is still matched when it is
  // reached with or without a share tag.
  if (bgIsAllowlisted(host)) {
    const key = guardianPageKeyCore(raw);
    if (key && pages) pages.push(key);
    return;
  }

  // One hostname, many unrelated tenants: match the page, never the host.
  // An entry WITH a query is kept whole (its page key): on these hosts the
  // query is often what names the file or paste (mediafire.com/?k3j2h1x9q,
  // pastebin.com/raw.php?i=AbCd1234), and dropping it used to turn one listed
  // link into a warning on the homepage and on every other link to the same
  // endpoint. An entry with no query keeps its path, so it still matches the
  // same link with tracking parameters added. A bare homepage is dropped: it
  // would be the whole site again.
  if (guardianHostOnList(host, GUARDIAN_PATH_MATCH_HOSTS)) {
    let hasQuery = false;
    try {
      hasQuery = !!new URL(raw).search;
    } catch {
      return;
    }
    if (hasQuery) {
      const key = guardianPageKey(raw);
      if (key) urls.push(key);
    } else {
      const norm = guardianNormalizeUrl(raw);
      if (norm && norm !== bgOriginOf(raw)) urls.push(norm);
    }
    return;
  }

  // Shared ad/click infrastructure: the hostname identifies the NETWORK, not
  // the threat, so blocking it would take down every advert click on the web.
  // Record nothing at all.
  //
  // We deliberately do NOT follow the wrapper to its payload here. An ad URL's
  // query string carries the PUBLISHER page as often as the destination
  // (?url=<the site the ad appeared on>), so ingesting inner values would
  // blocklist innocent sites wholesale: one malvertising row naming a local
  // newspaper would put that newspaper behind a full-page scam warning. The
  // click chain is still followed at CHECK time (see checkUrlsEach), where a
  // wrong answer costs one unneeded lookup instead of a permanent stored
  // verdict about a site nobody reported.
  if (guardianHostOnList(host, GUARDIAN_AD_FRAME_HOSTS)) return;

  hosts.push(host);
}

// One CSV line into its fields. Handles quoted fields and doubled quotes
// inside them ("a ""b"" c"), which is how URLhaus writes every column.
function bgParseCsvLine(line) {
  const out = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          cur += '"';
          i++;
        } else {
          quoted = false;
        }
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ",") {
      out.push(cur);
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur);
  return out.map((f) => f.trim());
}

// The addresses in a feed body. Written defensively, because the URLhaus
// format already changed once under us:
//   - "#" lines are comments, except that the "# id,dateadded,url,..." one
//     names the columns, and is used to find the url and url_status columns;
//   - with no such header, the url is column 2 (URLhaus's long-standing layout);
//   - where a url_status column exists, only "online" rows are kept: an
//     offline malware address is often a cleaned-up, innocent site;
//   - a plain one-address-per-line body (the old format, and OpenPhish) works
//     too.
function bgFeedLines(text) {
  const out = [];
  let urlCol = -1;
  let statusCol = -1;
  const readHeader = (fields) => {
    const names = fields.map((f) => f.toLowerCase());
    if (!names.includes("url")) return false;
    urlCol = names.indexOf("url");
    statusCol = names.indexOf("url_status");
    return true;
  };
  for (const line of String(text || "").split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    if (t.startsWith("#")) {
      const body = t.replace(/^#+\s*/, "");
      if (body.includes(",")) readHeader(bgParseCsvLine(body));
      continue;
    }
    // A bare address with no spaces is the plain format. A CSV row never
    // starts with the address: it starts with an id or a quote.
    if (/^https?:\/\/\S+$/i.test(t)) {
      out.push(t);
      continue;
    }
    const fields = bgParseCsvLine(t);
    // A header row written without the "#".
    if (urlCol < 0 && !fields.some((f) => /^https?:\/\//i.test(f)) && readHeader(fields)) {
      continue;
    }
    const col = urlCol >= 0 ? urlCol : 2;
    const raw = fields[col] || "";
    if (!/^https?:\/\//i.test(raw)) continue;
    if (statusCol >= 0) {
      if ((fields[statusCol] || "").toLowerCase() !== "online") continue;
    } else if (urlCol < 0) {
      // No header at all: in URLhaus's own layout column 3 is the status.
      // Honoured only when it plainly IS one, so an unknown layout is not
      // emptied by accident.
      const st = (fields[3] || "").toLowerCase();
      if (st === "offline" || st === "unknown") continue;
    }
    out.push(raw);
  }
  return out;
}

// Fetch and parse one feed. Throws, with a readable message and the HTTP
// status where there is one, on any failure. A 410 used to be recorded as
// "empty response", which told nobody that the address had been retired.
async function fetchFeed(feed) {
  const url = feed.url();
  if (!url) throw Object.assign(new Error("needs-key"), { needsKey: true });
  const res = await fetch(url, { credentials: "omit", cache: "no-store" });
  if (!res.ok) {
    throw Object.assign(new Error("HTTP " + res.status), { httpStatus: res.status });
  }
  const text = await res.text();
  const hosts = [];
  const urls = [];
  const pages = [];
  for (const raw of bgFeedLines(text)) ingestFeedUrl(raw, hosts, urls, pages);
  if (!hosts.length && !urls.length && !pages.length) {
    throw Object.assign(new Error("empty response"), { httpStatus: res.status });
  }
  return { hosts, urls, pages };
}

function bgFeedCount(c) {
  return c ? c.hosts.length + c.urls.length + c.pages.length : 0;
}

async function refreshBlocklist() {
  try {
    // Each feed is cached SEPARATELY with the time it last succeeded, and the
    // blocklist is the union of whatever is cached and still fresh. Before
    // this, the combined list was rebuilt only from feeds that answered, so
    // if one feed was down its entries silently vanished until it came back.
    const stored = await chrome.storage.local.get([
      "feedCache",
      "blocklistHosts",
      "blocklistUrls",
      "blocklistUpdated"
    ]);
    const cache = bgMigrateFeedCache(stored.feedCache);
    const hadCache = Object.keys(cache).length > 0;
    const status = {};
    const results = await Promise.allSettled(FEEDS.map(fetchFeed));
    const now = Date.now();
    let anyOk = false;

    // Status for whoever is helping, keyed by feed id:
    //   ok        succeeded this time
    //   stale     failed now, last success within FEED_MAX_AGE_DAYS: still used
    //   expired   failed, last success older than that: NOT used
    //   failed    failed, and has never succeeded: nothing to use
    //   needs-key URLhaus with no key configured: no request was made
    FEEDS.forEach((feed, i) => {
      const r = results[i];
      if (r.status === "fulfilled") {
        anyOk = true;
        cache[feed.id] = { ...r.value, at: now, v: FEED_CACHE_VERSION };
        status[feed.id] = {
          state: "ok",
          lastSuccess: now,
          count: bgFeedCount(cache[feed.id]),
          checkedAt: now
        };
        return;
      }
      const kept = cache[feed.id];
      const fresh = !!kept && bgFeedFresh(kept.at, now);
      const err = r.reason || {};
      const s = {
        state: err.needsKey ? "needs-key" : fresh ? "stale" : kept && kept.at ? "expired" : "failed",
        lastSuccess: kept ? kept.at : 0,
        count: fresh ? bgFeedCount(kept) : 0,
        checkedAt: now
      };
      if (typeof err.httpStatus === "number") s.httpStatus = err.httpStatus;
      if (!err.needsKey) s.error = bgRedactKey(err.message || err);
      status[feed.id] = s;
    });

    // Always rebuilt, even when it comes out empty: data past its age limit
    // must stop being used, not linger because nothing replaced it.
    const union = bgUnionFeeds(cache, now);
    // The old single blob, on the same terms as loadBlocklist: only for an
    // install that never had a per-feed cache, only while it is fresh, and
    // only until a feed succeeds and replaces it.
    if (!hadCache && !anyOk && bgFeedFresh(stored.blocklistUpdated, now)) {
      for (const h of stored.blocklistHosts || []) if (h) union.hosts.add(h);
      for (const u of stored.blocklistUrls || []) if (bgPre12LinkUsable(u)) union.urls.add(u);
      union.freshUntil = Math.min(union.freshUntil, stored.blocklistUpdated + FEED_MAX_AGE_MS);
    }
    bgInstallBlocklist(union);

    const write = { feedCache: cache, blocklistStatus: status };
    if (anyOk) write.blocklistUpdated = now;
    await chrome.storage.local.set(write);
    // The old single-blob copy is superseded the moment any feed succeeds.
    // Left in place, a later blocklistUpdated would make it look fresh.
    if (anyOk && chrome.storage.local.remove) {
      await chrome.storage.local.remove(["blocklistHosts", "blocklistUrls"]).catch(() => {});
    }
  } catch (e) {
    // offline, storage unavailable etc: keep the previous list
  }
}

// Shared-hosting platforms that must never be trusted wholesale: a single
// entry would trust every portal/site hosted there, including phishing.
// Also used to purge any such entry stored by the pre-fix remember logic.
const NEVER_TRUST_WHOLESALE = new Set([
  "site.com", "my.site.com", "force.com", "wixsite.com", "weebly.com",
  "blogspot.com", "godaddysites.com", "pages.dev", "netlify.app",
  "vercel.app", "web.app", "firebaseapp.com", "github.io", "herokuapp.com",
  "glitch.me", "repl.co", "surge.sh"
]);

async function purgeBadUserAllowlistEntries() {
  const { guardianUserAllowlist } = await chrome.storage.local.get("guardianUserAllowlist");
  if (!Array.isArray(guardianUserAllowlist)) return;
  const cleaned = guardianUserAllowlist.filter((d) => !NEVER_TRUST_WHOLESALE.has(d));
  if (cleaned.length !== guardianUserAllowlist.length) {
    await chrome.storage.local.set({ guardianUserAllowlist: cleaned });
  }
}

chrome.runtime.onInstalled.addListener(() => {
  refreshBlocklist();
  // Caught here rather than inside: a storage read that fails at install time
  // is not worth an unhandled rejection in the worker log, and the purge is a
  // tidy-up that the next install can just as well do.
  purgeBadUserAllowlistEntries().catch(() => {});
  bgDropSoftForReported().catch(() => {});
  chrome.alarms.create("guardian-refresh-blocklist", {
    periodInMinutes: FEED_REFRESH_MINUTES
  });
});
chrome.runtime.onStartup.addListener(refreshBlocklist);

// Earlier versions let the button on the warning itself soften a site (level 1),
// even on a site the person had reported, so the next visit showed
// only the small reminder while the popup said "You reported this site". No
// version writes that combination any more; this removes what an earlier one
// left behind. Only level-1 entries that a report of the person's covers: a
// silence (2) was chosen in the popup, and is left alone.
async function bgDropSoftForReported() {
  const s = await chrome.storage.local.get(["guardianDismissals", "guardianUserBlocklist"]);
  const counts = s.guardianDismissals || {};
  const reported = (s.guardianUserBlocklist || []).map(bgNormEntry);
  let changed = false;
  for (const k of Object.keys(counts)) {
    if (counts[k] !== 1) continue;
    const d = bgNormEntry(k);
    const covered = reported.some((r) =>
      r.includes("://") || d.includes("://") ? r === d : d === r || d.endsWith("." + r)
    );
    if (covered) {
      delete counts[k];
      changed = true;
    }
  }
  if (changed) await chrome.storage.local.set({ guardianDismissals: counts });
}
chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "guardian-refresh-blocklist") refreshBlocklist();
});

// ---------------------------------------------------------------------------
// On-device AI verdict via Chrome's built-in Prompt API (Gemini Nano,
// Chrome 138+). Runs here because the API is only exposed to extension
// contexts, not to ordinary web pages. Fully local; never load-bearing.
// ---------------------------------------------------------------------------

// The model is slow at times (its first use after a browser start loads
// gigabytes into memory), and Chrome kills this service worker after ~30s
// without extension-API activity — LanguageModel calls do not count. Left
// alone, a slow prompt means the worker dies mid-verdict, sendResponse never
// fires, and the popup waits forever. Two defenses: a keep-alive ping while
// the model works, and a hard timeout so callers ALWAYS get an answer and
// the heuristics take over.
const AI_TIMEOUT_MS = 25000;

async function aiVerdict(title, text, hostname, reputation, category) {
  const keepAlive = setInterval(() => {
    chrome.runtime.getPlatformInfo(() => {}); // resets the worker idle timer
  }, 20000);
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), AI_TIMEOUT_MS);
  try {
    if (typeof LanguageModel === "undefined") return "unknown";
    // Raced against the deadline as well. availability() and create() can both
    // stall while the model loads, and only prompt() was covered before, so a
    // slow start could still leave the caller waiting past the timeout.
    const availability = await Promise.race([
      LanguageModel.availability(),
      new Promise((resolve) => setTimeout(() => resolve("timeout"), AI_TIMEOUT_MS))
    ]);
    if (availability === "timeout") return "unknown";
    if (availability !== "available") {
      // Kick off the one-time model download in the background so future
      // checks work; answer from heuristics in the meantime.
      if (availability === "downloadable") LanguageModel.create().catch(() => {});
      return "unknown";
    }
    return await Promise.race([
      runAiPrompt(title, text, hostname, reputation, category, abort.signal),
      new Promise((resolve) => setTimeout(() => resolve("unknown"), AI_TIMEOUT_MS))
    ]);
  } catch (e) {
    return "unknown"; // model unavailable, aborted by the timeout, etc.
  } finally {
    clearTimeout(timer);
    clearInterval(keepAlive);
  }
}

async function runAiPrompt(title, text, hostname, reputation, category, signal) {
  // Extra guidance when the page is a software-download portal (Softonic
  // style): here the danger is deceptive, not textual, so tell the model
  // what to look for.
  const downloadNote =
    category === "download"
      ? " This is a software DOWNLOAD page. Treat it as a scam if it uses " +
        "fake or misleading 'Download' buttons, bundles adware/PUPs with the " +
        "installer, pushes a download manager instead of the real app, " +
        "offers cracked/pirated software, keygens or activation keys, or " +
        "impersonates an official vendor. A clearly official vendor or a " +
        "well-known open-source project download is SAFE."
      : "";
  let session = null;
  try {
    session = await LanguageModel.create({ signal });
    const out = await session.prompt(
      "You judge whether a web page is a scam (fake virus alert, fake " +
      "sign-in page, fake store, prize fraud, crypto fraud, tech support " +
      "fraud, deceptive software download)." + downloadNote + " Weigh the web " +
      "address heavily: scam pages very often sit on look-alike, brand-" +
      "stuffed, or throwaway domains, while a matching, reputable address is " +
      "reassuring. Reply with exactly one word: SCAM or SAFE.\n\nWeb address: " +
      (hostname || "(unknown)") +
      "\nWhat we know about the address: " + (reputation || "nothing") +
      "\nPage title: " + title + "\nPage text: " + text,
      { signal }
    );
    if (/^\s*SCAM/i.test(out)) return "scam";
    if (/^\s*SAFE/i.test(out)) return "safe";
    return "unknown";
  } finally {
    if (session) session.destroy();
  }
}

const DEFAULT_STATS = {
  totalBlocked: 0,
  bySource: { website: 0, email: 0 },
  byDay: {}, // "YYYY-MM-DD" -> count, last 30 days
  log: [] // newest first, capped at LOG_CAP
};
const LOG_CAP = 50;

async function getStats() {
  const { stats } = await chrome.storage.local.get("stats");
  if (!stats) return structuredClone(DEFAULT_STATS);
  // Merge with defaults so older stored shapes never break the popup
  return {
    ...structuredClone(DEFAULT_STATS),
    ...stats,
    bySource: { ...DEFAULT_STATS.bySource, ...(stats.bySource || {}) },
    byDay: { ...(stats.byDay || {}) }
  };
}

// Detections can land at the same moment from several frames. Each one reads
// the stats, changes them, and writes them back, so without serialising them
// the later write silently discards the earlier one's count. Every update is
// queued behind the last.
let guardianStatsChain = Promise.resolve();
function recordDetection(detection) {
  guardianStatsChain = guardianStatsChain
    .then(() => guardianApplyDetection(detection))
    .catch(() => {});
  return guardianStatsChain;
}

async function guardianApplyDetection({ source, label, reason }) {
  const stats = await getStats();
  stats.totalBlocked += 1;
  stats.bySource[source] = (stats.bySource[source] || 0) + 1;
  stats.log.unshift({ time: Date.now(), source, label, reason });
  stats.log = stats.log.slice(0, LOG_CAP);

  // Counted per day as well. The log is capped at 50 entries, so once someone
  // passes 50 the week's total silently started shrinking - the number went
  // DOWN the more Guardian did.
  const day = new Date().toISOString().slice(0, 10);
  stats.byDay = stats.byDay || {};
  stats.byDay[day] = (stats.byDay[day] || 0) + 1;
  const cutoff = Date.now() - 30 * 24 * 60 * 60 * 1000;
  for (const d of Object.keys(stats.byDay)) {
    if (new Date(d + "T00:00:00Z").getTime() < cutoff) delete stats.byDay[d];
  }
  await chrome.storage.local.set({ stats });
  return stats.totalBlocked;
}

// Is this message from one of Guardian's own pages (the popup), rather than
// from a content script? Content scripts report the address of the WEB PAGE
// they run in; only an extension page has an address inside the extension.
//
// This matters because a content script's buttons sit inside a page that the
// scam controls. The page cannot call the extension directly, but it can
// click those buttons with a script, and before this every message they send
// was taken as the person's own decision. The decisions that permanently
// silence a site or touch the person's reports are now accepted from the
// popup only, which no web page can reach.
function guardianFromExtensionPage(sender) {
  let base = "";
  try {
    base = chrome.runtime.getURL("");
  } catch (e) {
    return false;
  }
  // An empty or relative base would make every address "start with" it.
  if (!base || !base.includes("://")) return false;
  return !!(sender && typeof sender.url === "string" && sender.url.startsWith(base));
}

// Where a dismissal about this page is kept in guardianDismissals, and which
// stored entries apply to it.
//   - On a page-scoped host (trusted, or shared by many unrelated people) the
//     entry is the page key, and only that exact entry counts. One dismissal
//     on storage.googleapis.com/bucket-a used to cover the whole host, so a
//     listed phishing page in somebody else's bucket was quietly softened.
//     A homepage there has no key and is never remembered: it is the site.
//   - Everywhere else the entry is the hostname and covers its subdomains, as
//     before, and page-key entries are ignored.
//
// On a page-scoped host the entry written is the page's core key (see
// guardianPageKeyCore: no share tag, pre-filled email or signature kept), and
// an entry applies if it is any stored form of this page (an older full key
// included). Host and address are taken without a trailing dot.
function bgDismissalScope(host, url) {
  host = bgBareHost(host);
  url = bgBareUrl(url);
  const pageScoped = bgPageScopedHost(host);
  if (!pageScoped) return { host, pageScoped, key: host, keys: [] };
  const keys = bgPageKeysOn(host, url);
  return { host, pageScoped, key: keys.length ? guardianPageKeyCore(url) : "", keys };
}

function bgDismissalApplies(stored, scope) {
  const d = bgNormEntry(stored);
  if (scope.pageScoped) return !!d && scope.keys.includes(d);
  if (!d || d.includes("://")) return false;
  return scope.host === d || scope.host.endsWith("." + d);
}

// The guardianUserAllowlist of 1.0 (one click trusted a host for good) counts
// as "quiet" on ordinary hosts only. On a page-scoped host a whole-host entry
// is exactly what the line above refuses to honour.
function bgLegacyTrustApplies(d, scope) {
  if (scope.pageScoped || !d || String(d).includes("://")) return false;
  d = bgBareHost(d);
  return scope.host === d || scope.host.endsWith("." + d);
}

// Log a reported false positive. That is all an in-page "This is not a scam"
// does, besides closing the warning in front of the person.
//
// It used to do more: a full-page dismissal also softened the next warning
// on that site to the small reminder. That made a click inside the page - the
// one place a scam controls - a lasting change to how Guardian treats the
// site, and the external review asked for exactly the opposite: let the
// in-page button close the warning, and make any lasting change in the
// toolbar popup, which names the site it affects and which no page can reach.
// Softening is now "softenSite" below, from the popup only. The stored levels
// it and silenceSite write are the same as before:
//   1 -> the calm reminder strip instead of the full-page takeover
//   2 -> silent on that host (or page)
// Conclusive evidence is never softened, however it was asked for: see
// guardianConclusive in content/page-scan.js. Nothing here ever touches the
// person's own reports (guardianUserBlocklist).
async function recordMistake(msg) {
  const store = await chrome.storage.local.get("mistakes");
  const mistakes = store.mistakes || [];
  mistakes.unshift({
    time: Date.now(),
    hostname: String(msg.hostname || "").slice(0, 253),
    source: String(msg.source || "website").slice(0, 40),
    reason: String(msg.reason || "").slice(0, 300)
  });
  await chrome.storage.local.set({ mistakes: mistakes.slice(0, 100) });
}

// "This is not a scam", from the popup only, after the person confirmed it
// for the site it names: show the small reminder there from now on instead of
// the full warning (level 1). A count already at 2 (silenced) is left alone.
// On a trusted or shared host it covers this one page, and a homepage there
// cannot be softened ("trusted-root"), for the same reason it cannot be
// reported: its key would be the whole site.
async function softenSite(hostname, url) {
  const host = bgRequestHost(hostname, url);
  if (!host) return { ok: false, reason: "no-host" };
  const scope = bgDismissalScope(host, url);
  if (!scope.key) return { ok: false, reason: "trusted-root" };
  const store = await chrome.storage.local.get(["guardianDismissals", "mistakes"]);
  const counts = store.guardianDismissals || {};
  counts[scope.key] = Math.max(counts[scope.key] || 0, 1);
  const mistakes = store.mistakes || [];
  mistakes.unshift({
    time: Date.now(),
    hostname: host,
    source: "popup-not-a-scam",
    reason: "the person said in the popup that this site is not a scam"
  });
  await chrome.storage.local.set({
    guardianDismissals: counts,
    mistakes: mistakes.slice(0, 100)
  });
  return { ok: true, scope: scope.pageScoped ? "page" : "site" };
}

// "Stop reminding me" about this site, from the popup only: the person has
// now said twice, deliberately, that this site is fine. On a trusted or
// shared host it silences this one page, and a homepage there cannot be
// silenced at all ("trusted-root"), for the same reason it cannot be
// reported: its key would be the whole site.
async function silenceSite(hostname, url) {
  const host = bgRequestHost(hostname, url);
  if (!host) return { ok: false, reason: "no-host" };
  const scope = bgDismissalScope(host, url);
  if (!scope.key) return { ok: false, reason: "trusted-root" };
  const store = await chrome.storage.local.get("guardianDismissals");
  const counts = store.guardianDismissals || {};
  counts[scope.key] = 2;
  await chrome.storage.local.set({ guardianDismissals: counts });
  return { ok: true, scope: scope.pageScoped ? "page" : "site" };
}

// Drop every stored dismissal that applies to this page. Returns whether
// anything changed.
function bgDropDismissals(counts, scope) {
  let changed = false;
  for (const k of Object.keys(counts)) {
    if (bgDismissalApplies(k, scope)) {
      delete counts[k];
      changed = true;
    }
  }
  return changed;
}

// Remember that the person corrected a download-ad neutralization on this
// host, so the feature stays quiet there. Deliberately a different store from
// guardianUserAllowlist: this must never disable scam detection.
async function adOptOut(hostname) {
  const { guardianAdOptOut } = await chrome.storage.local.get("guardianAdOptOut");
  const set = new Set(guardianAdOptOut || []);
  set.add(hostname);
  await chrome.storage.local.set({ guardianAdOptOut: [...set] });
}

// The host a popup request is about: from the page address when there is one
// (it is what the popup read off the tab), else the hostname given.
function bgRequestHost(hostname, url) {
  return bgBareHost(guardianHostOf(url || "") || hostname);
}

// Add a person-reported scam to their personal blocklist (and the live
// in-memory set) so it is blocked right away. There is no shared community
// backend, so this protects this user; the popup separately offers to
// forward the report to a public database that does protect everyone.
//
// On a trusted or shared host the report names that ONE PAGE (its page key),
// never the site: reporting one phishing Google Form must not warn on every
// Google Doc. A trusted homepage cannot be reported at all, because its page
// key would be the whole site again, and neither can any page of Gmail
// (guardianPageKey gives no key there): Gmail keeps every view after the "#",
// so a key would be the person's whole mailbox. Everywhere else the hostname
// is stored, which also covers the site's subdomains.
async function reportScam(hostname, url) {
  const host = bgRequestHost(hostname, url);
  if (!host) return { ok: false, reason: "no-host" };
  const dscope = bgDismissalScope(host, url);
  let entry = host;
  let scope = "site";
  if (dscope.pageScoped) {
    entry = dscope.key;
    if (!entry) return { ok: false, reason: "trusted-root" };
    scope = "page";
  }
  const store = await chrome.storage.local.get([
    "guardianUserBlocklist",
    "guardianDismissals",
    "guardianUserAllowlist"
  ]);
  const set = new Set(store.guardianUserBlocklist || []);
  set.add(entry);
  const write = { guardianUserBlocklist: [...set] };

  // Reporting a scam is how a person TAKES BACK a previous "this is not a
  // scam". Without this the old answer wins: the warning stays softened or
  // silent, the person presses Report, and nothing visibly changes. Clear
  // the dismissals that apply to this page (on a trusted or shared host, the
  // one for this page only) and, on an ordinary host, the legacy trusted
  // entry for it.
  const counts = store.guardianDismissals || {};
  let dropped = bgDropDismissals(counts, dscope);
  // ...and, for a whole-site report, what was said about its subdomains: a
  // softening of login.example.com left in place gave the person's own report
  // of example.com only the small reminder there.
  if (!dscope.pageScoped) {
    for (const k of Object.keys(counts)) {
      const d = bgNormEntry(k);
      if (!d.includes("://") && d.endsWith("." + entry)) {
        delete counts[k];
        dropped = true;
      }
    }
  }
  if (dropped) write.guardianDismissals = counts;

  const ua = store.guardianUserAllowlist || [];
  const keep = ua.filter((d) => !bgLegacyTrustApplies(d, dscope));
  if (keep.length !== ua.length) write.guardianUserAllowlist = keep;

  await chrome.storage.local.set(write);
  if (userBlocked) userBlocked.add(entry);
  return { ok: true, scope };
}

// "This is not a scam after all": withdraw the person's own report. Removes
// the exact page entry for this address and, on an ordinary host, every
// whole-site entry covering it, so it undoes either kind of report. On a
// trusted or shared host a whole-site entry never counted (see blockSource),
// so it is not touched: "googleapis.com" would also be a report about other
// hosts that do not share the rule.
async function withdrawReport(hostname, url) {
  url = bgBareUrl(url);
  const host = bgRequestHost(hostname, url);
  if (!host) return;
  const pageKeys = bgPageKeysOn(host, url);
  const pageScoped = bgPageScopedHost(host);
  const drop = (raw) => {
    const d = bgNormEntry(raw);
    return d.includes("://")
      ? pageKeys.includes(d)
      : !pageScoped && (host === d || host.endsWith("." + d));
  };
  const store = await chrome.storage.local.get(["guardianUserBlocklist", "mistakes"]);
  const keep = (store.guardianUserBlocklist || []).filter((d) => !drop(d));
  const mistakes = store.mistakes || [];
  mistakes.unshift({
    time: Date.now(),
    hostname: host,
    source: "withdrawn-report",
    reason: "the person withdrew their own report"
  });
  await chrome.storage.local.set({
    guardianUserBlocklist: keep,
    mistakes: mistakes.slice(0, 100)
  });
  if (userBlocked) {
    for (const d of [...userBlocked]) if (drop(d)) userBlocked.delete(d);
  }
}

// "Warn me here again": take back every dismissal that applies to this page
// (on a trusted or shared host, the one for this page), and on an ordinary
// host the legacy trusted entry too.
async function clearDismissal(hostname, url) {
  const host = bgRequestHost(hostname, url);
  if (!host) return;
  const scope = bgDismissalScope(host, url);
  const store = await chrome.storage.local.get([
    "guardianDismissals",
    "guardianUserAllowlist"
  ]);
  const counts = store.guardianDismissals || {};
  bgDropDismissals(counts, scope);
  const ua = (store.guardianUserAllowlist || []).filter((d) => !bgLegacyTrustApplies(d, scope));
  await chrome.storage.local.set({
    guardianDismissals: counts,
    guardianUserAllowlist: ua
  });
}

// Where this page stands with the person, for the popup's one button:
//   reported  they reported it (the site, or on a trusted host this page)
//   quiet     they silenced warnings here (or trusted it under 1.0)
//   soft      they dismissed one warning here, so warnings are gentler
//   none      none of the above
// The popup used to work this out itself from raw storage, which meant two
// copies of the matching rules that could (and did) drift apart.
async function siteState(url) {
  url = bgBareUrl(url);
  const host = guardianHostOf(url || "");
  if (!host) return { state: "none", scope: "site", host: "" };
  const dscope = bgDismissalScope(host, url);
  const pageScoped = dscope.pageScoped;
  const scope = pageScoped ? "page" : "site";
  const pageKeys = guardianPageKeysFor(url);
  const store = await chrome.storage.local.get([
    "guardianUserBlocklist",
    "guardianDismissals",
    "guardianUserAllowlist"
  ]);
  const hit = (d) => host === d || host.endsWith("." + d);
  const blocklist = (store.guardianUserBlocklist || []).map(bgNormEntry);
  const reported = blocklist.some((d) =>
    d.includes("://") ? pageKeys.includes(d) : !pageScoped && hit(d)
  );
  if (reported) return { state: "reported", scope, host };
  // A report on this whole site made by an older Guardian, which saved the
  // site's name. On a trusted or shared site a whole-site report is no longer
  // honoured (it would warn on every page of Google, or of every shared
  // bucket), and it used to be ignored without a word: no warning, and the
  // popup offered "Report" as if nothing had ever been reported. The popup
  // now says what happened to it.
  const oldReport =
    pageScoped && blocklist.some((d) => !String(d).includes("://") && hit(d));
  let level = 0;
  const counts = store.guardianDismissals || {};
  for (const k of Object.keys(counts)) {
    if (bgDismissalApplies(k, dscope)) level = Math.max(level, counts[k] || 0);
  }
  if (level >= 2 || (store.guardianUserAllowlist || []).some((d) => bgLegacyTrustApplies(d, dscope))) {
    return { state: "quiet", scope, host, oldReport };
  }
  return { state: level === 1 ? "soft" : "none", scope, host, oldReport };
}

// ---------------------------------------------------------------------------
// Tabs Guardian has warned about. The warning itself lives inside the page,
// and the page is the scam's: it can delete the warning, or plant a decoy
// that stops it being drawn. So the worker keeps its own note of every tab it
// warned about and puts a red "!" on the toolbar button for that tab, which
// no page can touch, and the popup asks here (tabStatus) before anything else.
// Mirrored into session storage because this worker is evicted after ~30s of
// inactivity, which is far shorter than the time a person spends on a page.
// ---------------------------------------------------------------------------
const tabFlags = new Map();

// Chrome's API calls return promises in MV3 but plain values in older
// builds and in tests. Failure here must never break the warning path.
function bgQuiet(fn) {
  try {
    const r = fn();
    if (r && typeof r.catch === "function") r.catch(() => {});
  } catch (e) {
    // the badge is a convenience; the in-page warning does not depend on it
  }
}

function bgWithoutFragment(url) {
  return String(url || "").split("#")[0];
}

// The note kept for a warned tab:
//   reason      what the warning said
//   url         the page's address without its "#..." (the fragment never
//               changes the page, and the popup compares without it). For a
//               warning raised by a fake sign-in frame, when Chrome does not
//               give the worker the tab's address, this is "": the worker does
//               not invent an address it was never told.
//   documentId  the warned document, so the probe below reaches that
//               document and no other
//   frameId     the frame it is in: 0 for the page itself, or the fake
//               sign-in frame that raised a warning from inside the page
//   softenable  whether "This is not a scam" in the popup would change this
//               warning: only for the page's own finding (not a frame's), and
//               not for conclusive evidence, which is never softened
//   at          when
function flagTab(tabId, reason, url, documentId, frameId, softenable) {
  const flag = {
    reason: String(reason || "").slice(0, 300),
    url: bgWithoutFragment(url),
    frameId: Number.isInteger(frameId) ? frameId : 0,
    softenable: softenable === true,
    at: Date.now()
  };
  if (typeof documentId === "string" && documentId) flag.documentId = documentId;
  tabFlags.set(tabId, flag);
  bgQuiet(() => chrome.storage.session.set({ ["flag:" + tabId]: flag }));
  if (chrome.action) {
    bgQuiet(() => chrome.action.setBadgeText({ tabId, text: "!" }));
    bgQuiet(() => chrome.action.setBadgeBackgroundColor({ tabId, color: "#b3261e" }));
    bgQuiet(() => chrome.action.setTitle({ tabId, title: guardianT("badge_title") }));
  }
}

function clearTabFlag(tabId) {
  const had = tabFlags.delete(tabId);
  bgQuiet(() => chrome.storage.session.remove("flag:" + tabId));
  if (chrome.action) {
    bgQuiet(() => chrome.action.setBadgeText({ tabId, text: "" }));
    // Back to the manifest's own name for the button.
    if (had) bgQuiet(() => chrome.action.setTitle({ tabId, title: chrome.runtime.getManifest().name }));
  }
}

// Take the red "!" off this tab after a decision in the popup, but only when
// the flag is about the page that was decided on: the tab can move on while
// the popup is open, and a decision about one page used to clear the mark of
// whatever page the tab showed by then. Returns the flag it cleared, if any.
async function bgClearFlagFor(tabId, url) {
  const flag = await bgFlagAbout(tabId, url);
  if (flag) clearTabFlag(tabId);
  return flag;
}

// This tab's flag, if it is about the page `url` names.
async function bgFlagAbout(tabId, url) {
  if (!Number.isInteger(tabId)) return null;
  const flag = await tabFlagFor(tabId);
  if (!flag) return null;
  const same = (a) => bgWithoutFragment(bgBareUrl(a));
  if (flag.url && url && same(flag.url) !== same(url)) return null;
  return flag;
}

async function tabFlagFor(tabId) {
  const inMemory = tabFlags.get(tabId);
  if (inMemory) return inMemory;
  try {
    const s = await chrome.storage.session.get("flag:" + tabId);
    const flag = (s && s["flag:" + tabId]) || null;
    if (flag) tabFlags.set(tabId, flag); // repopulate after eviction
    return flag;
  } catch (e) {
    return null;
  }
}

// Is the warned page still there, still warning? Asked of the warned
// document itself (a new document, after a real navigation, cannot answer for
// it). The page scanner answers {flagged, href}: flagged is true for as long as
// that document has been found to be a scam - including after the person
// closed the warning on the page, because closing it is not the person saying
// the page is fine (that is said in the popup), and the toolbar mark is the
// one part of the warning the page cannot reach.
//   - {flagged:true}: the same document, still warned. The flag stays, and
//     for the page itself its address follows the page (a scam can change its
//     own address with history.replaceState without being a new page).
//   - {flagged:false}, no answer, or an error (no such document any more, a
//     chrome:// page, a page Guardian does not run on): cleared. A red "!"
//     left on an innocent page would be a false alarm of its own.
// A warning raised by a fake sign-in FRAME is asked of that frame. Asking the
// page around it instead cleared the mark at the first advert reload whenever
// the page itself could not show the relayed warning (a trusted site, or one
// the person had softened) while the frame was still warning. If the frame is
// gone, the page itself is asked whether it is still showing the warning it
// was sent.
// The answer comes from Guardian's own content script; a web page cannot
// send it.
function bgAskStillHere(tabId, frameId, documentId) {
  return bgAskDocument(tabId, frameId, documentId, { type: "guardianStillHere" });
}

// One question to one warned document. A scam page can freeze its own main
// thread (a browser-locker loop), and the content script shares it, so the
// answer may never come; the popup asks this while it waits to show the red
// "Guardian warned you about this page", and must not wait forever.
// No answer in time counts as no answer.
const GUARDIAN_PAGE_ANSWER_MS = 500;
function bgAskDocument(tabId, frameId, documentId, msg, waitMs) {
  const opts = { frameId: Number.isInteger(frameId) ? frameId : 0 };
  if (documentId) opts.documentId = documentId;
  const ask = Promise.resolve()
    .then(() => chrome.tabs.sendMessage(tabId, msg, opts))
    .catch(() => null);
  if (!waitMs) return ask;
  return Promise.race([ask, new Promise((r) => setTimeout(() => r(null), waitMs))]);
}

function bgProbeTabFlag(tabId, flag) {
  const frameId = Number.isInteger(flag.frameId) ? flag.frameId : 0;
  return bgAskStillHere(tabId, frameId, flag.documentId)
    .then((reply) => {
      if ((reply && reply.flagged === true) || frameId === 0) return { reply, top: frameId === 0 };
      return bgAskStillHere(tabId, 0).then((topReply) => ({ reply: topReply, top: true }));
    })
    .then(async ({ reply, top }) => {
      // Only act on the flag that was asked about. A new warning that landed
      // while the question was out is not overruled by the old answer.
      const now = await tabFlagFor(tabId);
      if (!now || now.at !== flag.at) return;
      if (reply && reply.flagged === true) {
        const href = top ? bgWithoutFragment(typeof reply.href === "string" ? reply.href : "") : "";
        if (href && href !== now.url) {
          const moved = Object.assign({}, now, { url: href });
          tabFlags.set(tabId, moved);
          bgQuiet(() => chrome.storage.session.set({ ["flag:" + tabId]: moved }));
        }
        return;
      }
      clearTabFlag(tabId);
    })
    .catch(() => {});
}

if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (!changeInfo) return;
    // Something about the page changed: ask whether the warned page is still
    // there (see bgProbeTabFlag). Asked on a new address and when a load
    // finishes. A load STARTING is not enough on its own any more: Chrome
    // reports a sub-frame's load (an advert refreshing, an iframe the page
    // adds) as the tab loading, with no address, and clearing on that let a
    // warned page wipe its own badge without going anywhere. A real
    // navigation still ends in "complete", and by then the warned document is
    // gone and cannot answer.
    if (changeInfo.url !== undefined || changeInfo.status === "complete") {
      tabFlagFor(tabId)
        .then((flag) => (flag ? bgProbeTabFlag(tabId, flag) : undefined))
        .catch(() => {});
    }
  });
}

// Tabs whose TOP frame has classified itself as a software-download portal,
// mapped to that frame's origin. Lets an advert frame that appears after the
// one-shot broadcast arm itself. Dropped when the tab closes; a navigation to
// a different site is handled by the origin having to match.
const portalTabs = new Map();
chrome.tabs.onRemoved.addListener((tabId) => {
  portalTabs.delete(tabId);
  chrome.storage.session.remove("portal:" + tabId).catch(() => {});
  // The tab's warning note goes with it. No badge call: the tab is gone.
  tabFlags.delete(tabId);
  bgQuiet(() => chrome.storage.session.remove("flag:" + tabId));
});

// Mirrored into session storage because this worker is evicted after ~30s of
// inactivity, which is shorter than the time a person spends reading a page.
function rememberPortal(tabId, origin) {
  portalTabs.set(tabId, origin);
  try {
    chrome.storage.session.set({ ["portal:" + tabId]: origin }).catch(() => {});
  } catch (e) {
    // session storage unavailable: the in-memory map still covers this session
  }
}

async function portalOriginFor(tabId) {
  const inMemory = portalTabs.get(tabId);
  if (inMemory) return inMemory;
  try {
    const s = await chrome.storage.session.get("portal:" + tabId);
    const origin = s["portal:" + tabId] || "";
    if (origin) portalTabs.set(tabId, origin); // repopulate after eviction
    return origin;
  } catch (e) {
    return "";
  }
}

function notify(source, reason) {
  const title =
    source === "email"
      ? guardianT("notif_title_email")
      : guardianT("notif_title_site");
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon128.png",
    title,
    message: reason,
    priority: 2
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg !== "object") return; // nothing a handler could answer
  sender = sender || {};
  if (msg.type === "checkUrl") {
    // isBlocked uses the explicit hostname when given (a demo-override from a
    // local test page) and otherwise derives it from the URL. Either way it
    // checks the person's own reported sites, shortener paths, and the feeds.
    blockSource(msg.href, msg.hostname || "")
      .then((source) => sendResponse({ blocked: !!source, source }))
      .catch(() => sendResponse({ blocked: false, source: "" }));
    return true; // async response
  }

  // On-device AI verdict, used by the content scripts (borderline pages)
  // and the popup's "Is this a scam?" button. Now given the web address and
  // a plain-language summary of what is locally known about it.
  if (msg.type === "aiCheck") {
    aiVerdict(
      String(msg.title || "").slice(0, 200),
      String(msg.text || "").slice(0, 3000),
      String(msg.hostname || ""),
      String(msg.reputation || ""),
      String(msg.category || "")
    )
      .then((verdict) => sendResponse({ verdict }))
      .catch(() => sendResponse({ verdict: "unknown" }));
    return true; // async response
  }

  // Used by the Gmail scanner: is any link in an email on the blocklist?
  // Links are checked as full URLs so shortener links match by path.
  if (msg.type === "checkHosts") {
    loadBlocklist().then(async () => {
      const urls = Array.isArray(msg.urls) ? msg.urls : [];
      let blockedHost = null;
      for (const u of urls) {
        if (await isBlocked(u, "")) {
          blockedHost = guardianHostOf(u);
          break;
        }
      }
      sendResponse({ blockedHost });
    }).catch(() => sendResponse({ blockedHost: null }));
    return true; // async response
  }

  // Which of these specific URLs are on the blocklist? Used to neutralize
  // individual bad download-ad buttons without touching the rest of the page.
  //
  // Each URL is followed through its click-tracker hops before being judged.
  // An ad click-through looks clean at its first hop and carries the real
  // destination in a query parameter, so checking only the literal href never
  // consults the payload host that a malware feed actually lists. Reports the
  // ORIGINAL url as bad so the caller can match it back to its element.
  if (msg.type === "checkUrlsEach") {
    loadBlocklist().then(async () => {
      const urls = Array.isArray(msg.urls) ? msg.urls : [];
      const bad = [];
      const badHosts = []; // parallel to bad: the hop that actually matched
      for (const u of urls) {
        const hops = guardianUnwrapClick(u);
        for (const hop of hops.length ? hops : [u]) {
          // A known-good download host is never judged, at any hop.
          if (guardianHostOnList(guardianHostOf(hop), GUARDIAN_DOWNLOAD_SAFE_HOSTS)) {
            continue;
          }
          if (await isBlocked(hop, "")) {
            bad.push(u);
            // The caller needs the ORIGINAL url to match it back to an
            // element, but must never NAME it to the person: a link shim like
            // l.facebook.com/l.php?u=<bad> would otherwise be announced as
            // "l.facebook.com has been reported as a scam".
            badHosts.push(guardianHostOf(hop));
            break;
          }
        }
      }
      sendResponse({ bad, badHosts });
    }).catch(() => sendResponse({ bad: [], badHosts: [] }));
    return true; // async response
  }

  // The top frame has classified itself as a software-download portal. Tell
  // every frame in the tab, so the ad-frame agents know they may act. Only a
  // top frame may arm, and the origin is taken from the SENDER, never from the
  // message, so a sub-frame cannot arm agents on someone else's behalf.
  // The ad-frame agents cannot read the shield setting or the per-site opt-out
  // themselves (they return before the storage read), so the worker re-checks
  // both here. Otherwise a frame armed by a stale top frame would keep acting
  // after the person switched the feature off.
  if (msg.type === "downloadPortal") {
    if (sender.tab && sender.tab.id !== undefined && sender.frameId === 0) {
      const tabId = sender.tab.id;
      const origin = sender.origin || "";
      chrome.storage.local
        .get(["guardianAdShield", "guardianAdOptOut"])
        .then((s) => {
          if (s.guardianAdShield === false) return;
          const host = guardianHostOf(origin);
          const opt = s.guardianAdOptOut || [];
          if (host && opt.some((d) => host === d || host.endsWith("." + d))) return;
          // Remembered so an advert frame that loads or refreshes AFTER this
          // one-shot broadcast can still ask (see portalStatus). Keyed to the
          // top frame's own origin, which the worker takes from the sender and
          // never from the message.
          rememberPortal(tabId, origin);
          chrome.tabs
            .sendMessage(tabId, { type: "guardianDownloadPortal", topOrigin: origin })
            .catch(() => {});
        })
        .catch(() => {});
    }
    return; // sync, no response
  }

  // An advert frame asking whether the page around it is a download portal.
  // The answer is the origin the TOP frame reported, so a frame cannot arm
  // itself by claiming to be somewhere it is not: it must already know the
  // real top origin to make use of the answer.
  if (msg.type === "portalStatus") {
    const tabId = sender.tab && sender.tab.id;
    if (tabId === undefined) {
      sendResponse({ topOrigin: "" });
      return;
    }
    // Re-checks the shield and the opt-out exactly as the downloadPortal
    // relay does, and reads through chrome.storage.session because this
    // worker is evicted while the person reads the page: the in-memory Map
    // would be empty for precisely the late ad-frame refresh this exists for.
    portalOriginFor(tabId)
      .then((origin) => {
        if (!origin) return sendResponse({ topOrigin: "" });
        return chrome.storage.local
          .get(["guardianAdShield", "guardianAdOptOut"])
          .then((s) => {
            if (s.guardianAdShield === false) return sendResponse({ topOrigin: "" });
            const host = guardianHostOf(origin);
            const opt = s.guardianAdOptOut || [];
            if (host && opt.some((d) => host === d || host.endsWith("." + d))) {
              return sendResponse({ topOrigin: "" });
            }
            sendResponse({ topOrigin: origin });
          });
      })
      .catch(() => sendResponse({ topOrigin: "" }));
    return true; // async response
  }

  // Restore every frame's neutralizations without recording an opt-out. Used
  // by the per-page cap's self-correction and by the popup's off switch, both
  // of which must be able to undo work done inside advert frames.
  if (msg.type === "adUndoAll") {
    if (sender.tab && sender.tab.id !== undefined) {
      chrome.tabs
        .sendMessage(sender.tab.id, { type: "guardianAdUndo" })
        .catch(() => {});
    }
    return; // sync, no response
  }

  // "This was the real download": undo a download-ad neutralization.
  //
  // This writes a SEPARATE guardianAdOptOut store, never guardianUserAllowlist.
  // The allowlist makes page-scan.js bail out of the whole content script, so
  // routing this through it would silently switch off ALL scam protection on
  // the site where the person was already having trouble. Correcting an advert
  // mistake must not cost them their scam protection.
  if (msg.type === "adOptOut" && msg.hostname) {
    adOptOut(String(msg.hostname).toLowerCase()).then(() => {
      if (sender.tab && sender.tab.id !== undefined) {
        chrome.tabs
          .sendMessage(sender.tab.id, { type: "guardianAdUndo" })
          .catch(() => {});
      }
      sendResponse({ ok: true });
    }).catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // The person pressed "This is not a scam" on a warning in the page: log the
  // false positive, and nothing else. It does not take the red "!" off the
  // tab and it does not change how Guardian treats the site: the warning is
  // drawn inside a page the scam controls, and the page can make that button
  // say anything or sit anywhere. The toolbar mark stays until the person
  // leaves the page, or says so in the popup (softenSite, silenceSite,
  // withdrawReport), which no page can reach.
  if (msg.type === "reportMistake") {
    recordMistake(msg)
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // Everything below changes or reveals the person's own decisions, so it is
  // accepted from Guardian's own pages only (the popup). A web page can click
  // Guardian's in-page buttons with a script; it cannot reach the popup. A
  // content script asking still gets an answer, so nothing waits forever.
  const POPUP_ONLY = [
    "withdrawReport",
    "clearDismissals",
    "reportScam",
    "silenceSite",
    "softenSite",
    "siteState",
    "tabStatus"
  ];
  if (POPUP_ONLY.includes(msg.type) && !guardianFromExtensionPage(sender)) {
    sendResponse({ ok: false, reason: "not-allowed" });
    return; // sync response
  }

  // "This is not a scam after all": withdraw a report WITHOUT recording a
  // dismissal. Routing this through reportMistake also softened future
  // warnings, so undoing a report left the site quieter than a site that had
  // never been reported at all.
  // The tab's red "!" goes too: the person has just said, from the popup,
  // that this page is fine, and a badge still saying otherwise would be a
  // warning about a page they no longer think is a scam.
  if (msg.type === "withdrawReport") {
    withdrawReport(msg.hostname, msg.url)
      .then(() => bgClearFlagFor(msg.tabId, msg.url))
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // "Warn me here again": take back the dismissal for this page (or host).
  if (msg.type === "clearDismissals") {
    clearDismissal(msg.hostname, msg.url)
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // The person reported a scam Guardian missed: the site, or on a trusted or
  // shared host this one page (the reply says which, so the popup can say so).
  if (msg.type === "reportScam") {
    reportScam(msg.hostname, msg.url)
      .then((r) => sendResponse(r))
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // "Stop reminding me" about this site: silence, reachable from the popup
  // only. Once it is accepted the tab's red "!" goes too, as for a withdrawn
  // report: the person has now said twice that the page is fine.
  if (msg.type === "silenceSite") {
    silenceSite(msg.hostname, msg.url)
      .then(async (r) => {
        if (r && r.ok) await bgClearFlagFor(msg.tabId, msg.url);
        sendResponse(r);
      })
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  // "This is not a scam", confirmed in the popup: the small reminder instead
  // of the full warning on this site from now on, and the tab's red "!" goes,
  // as for a withdrawn report.
  //
  // The page itself is told too, so the full warning in front of the person
  // turns into the small reminder now, not on the next visit: the popup said
  // "a small reminder", and a full warning left on screen while the reopened
  // popup described the site as softened contradicted it.
  //
  // The red mark goes only once the page says it has stepped down. A page
  // that now asks for a password is never softened, so it keeps its full
  // warning, and the popup must say so rather than "a small reminder"
  // (stillWarned); a page that does not answer keeps its mark too.
  if (msg.type === "softenSite") {
    (async () => {
      const r = await softenSite(msg.hostname, msg.url);
      if (r && r.ok) {
        const flag = await bgFlagAbout(msg.tabId, msg.url);
        if (flag) {
          // The popup waits for this, so not forever; but a busy page that
          // answers late has still stepped down, and its mark goes then.
          const LATE = {};
          const ask = bgAskDocument(msg.tabId, flag.frameId, flag.documentId, { type: "guardianSoftened" });
          const reply = await Promise.race([
            ask,
            new Promise((res) => setTimeout(() => res(LATE), GUARDIAN_PAGE_ANSWER_MS))
          ]);
          const clearIfSoftened = (rep) => {
            if (!rep || rep.softened !== true) return;
            return tabFlagFor(msg.tabId).then((now) => {
              if (now && now.at === flag.at) clearTabFlag(msg.tabId);
            });
          };
          if (reply === LATE) {
            r.pending = true;
            ask.then(clearIfSoftened).catch(() => {});
          } else if (reply && reply.softened === true) {
            clearTabFlag(msg.tabId);
          } else {
            r.stillWarned = true;
          }
        }
      }
      sendResponse(r);
    })().catch(() => sendResponse({ ok: false }));
    return true; // async response
  }

  if (msg.type === "siteState") {
    siteState(msg.url)
      .then((r) => sendResponse(r))
      .catch(() => sendResponse({ state: "none", scope: "site", host: "" }));
    return true; // async response
  }

  // Has Guardian warned about this tab? Answered from the worker's own note,
  // which the page cannot remove the way it can remove the warning itself.
  //
  // "softenable" is checked again with the warned document itself: a password
  // box that appeared after the warning makes the page one that is never
  // softened, and the popup must not offer "This website is not a scam" there.
  // No answer means no.
  if (msg.type === "tabStatus") {
    (async () => {
      const flag = await tabFlagFor(msg.tabId);
      if (!flag) return sendResponse({ flagged: false, reason: "", url: "" });
      let softenable = flag.softenable === true;
      if (softenable) {
        const reply = await bgAskDocument(
          msg.tabId,
          flag.frameId,
          flag.documentId,
          { type: "guardianStillHere" },
          GUARDIAN_PAGE_ANSWER_MS
        );
        softenable = !!(reply && reply.flagged === true && reply.conclusive === false);
      }
      sendResponse({ flagged: true, reason: flag.reason || "", url: flag.url || "", softenable });
    })().catch(() => sendResponse({ flagged: false, reason: "", url: "" }));
    return true; // async response
  }

  if (msg.type === "scamDetected") {
    recordDetection({
      source: msg.source,
      label: msg.label,
      reason: msg.reason
    })
      .then(() => notify(msg.source, msg.reason))
      .catch(() => {});

    // If the detection came from inside an iframe (browser-in-the-browser
    // fake login windows), relay it to every frame in the tab so the top
    // frame shows the full-page overlay as well.
    //
    // A SUB-FRAME MAY ONLY ESCALATE IF IT HOLDS CREDENTIALS. Ad creatives are
    // sub-frames too, and scareware creatives ("Your PC is infected - call
    // now") score as scams on their own text. Without this guard, one such
    // advert takes over an entirely legitimate page and the banner names the
    // ad server instead of the site the person is actually on. The
    // browser-in-the-browser case this relay exists for always has a
    // credential input; an advert does not.
    const mayEscalate = sender.frameId === 0 || msg.credential === true;
    if (
      msg.source === "website" &&
      mayEscalate &&
      sender.tab &&
      sender.tab.id !== undefined
    ) {
      // Noted here, and shown on the toolbar button, so the warning survives
      // the page deleting it (or never letting it be drawn). Same rule as the
      // overlay relay: an advert frame cannot put a "!" on a real page.
      // A fake sign-in frame's warning, with no tab address from Chrome, is
      // kept with url "" rather than an address the worker was never given;
      // only the top frame's warning names its document.
      const top = sender.frameId === 0;
      const tabUrl = sender.tab.url || (top ? sender.url : "") || "";
      flagTab(
        sender.tab.id,
        msg.reason,
        tabUrl,
        sender.documentId,
        sender.frameId,
        top && msg.conclusive === false
      );
      chrome.tabs
        .sendMessage(sender.tab.id, {
          type: "guardianShowOverlay",
          reason: msg.reason
        })
        .catch(() => {});
    }

    sendResponse({ ok: true });
    return; // sync response
  }

  if (msg.type === "closeTab" && sender.tab && sender.tab.id !== undefined) {
    chrome.tabs.remove(sender.tab.id);
    return;
  }
});
