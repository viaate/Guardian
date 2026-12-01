// The downloaded scam lists: what happens when a feed moves, breaks, or ages.
//
//   node test-pages/check-feeds.js
//
// Written after the 1.2.0 security review found that URLhaus had retired its
// keyless address (HTTP 410). Guardian wrote that down as "empty response",
// kept September's data on old installs forever, had no malware list at all
// on new ones, and nothing told anyone. Each block below is one part of that.
//
// No network: every fetch here is a stub, and nothing is ever requested from
// a real address.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);

const DAY = 24 * 60 * 60 * 1000;
const KEY = "Zx9TESTKEYqq81bb44c0ffee"; // a stand-in, not a real key
const OPENPHISH_URL =
  "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt";
const OLD_URLHAUS_URL = "https://urlhaus.abuse.ch/downloads/text_online/";

// The real background.js, with importScripts loading the real data files,
// except that data/feed-config.js gets the key under test (as the packager
// would write it into a package).
function makeWorker({ key = "", seed = {}, fetchImpl }) {
  const store = JSON.parse(JSON.stringify(seed));
  const requests = [];
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    URL, URLSearchParams, structuredClone, AbortController,
    setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    fetch: async (url, opts) => {
      requests.push(String(url));
      return fetchImpl ? fetchImpl(String(url), opts) : { ok: false, status: 503, text: async () => "" };
    },
    chrome: {
      runtime: {
        id: "x", getURL: (p) => "chrome-extension://x/" + (p || ""),
        getManifest: () => ({ name: "Guardian", version: "test" }),
        getPlatformInfo: (cb) => cb({}),
        onMessage: { addListener: (f) => { ctx.__msg = f; } },
        onInstalled: { addListener() {} }, onStartup: { addListener() {} }
      },
      storage: {
        local: {
          get: async (k) => {
            const out = {};
            for (const n of Array.isArray(k) ? k : [k]) if (n in store) out[n] = store[n];
            return JSON.parse(JSON.stringify(out));
          },
          set: async (o) => { Object.assign(store, JSON.parse(JSON.stringify(o))); },
          remove: async (k) => { for (const n of Array.isArray(k) ? k : [k]) delete store[n]; }
        },
        session: { get: async () => ({}), set: async () => {}, remove: async () => {} }
      },
      alarms: { create() {}, onAlarm: { addListener() {} } },
      tabs: { onRemoved: { addListener() {} }, onUpdated: { addListener() {} }, sendMessage: async () => {} },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} },
      notifications: { create() {} }
    }
  };
  ctx.importScripts = function () {
    for (const a of arguments) {
      const src = a === "data/feed-config.js"
        ? "const GUARDIAN_URLHAUS_AUTH_KEY = " + JSON.stringify(key) + ";"
        : fs.readFileSync(path.join(ROOT, String(a)), "utf8");
      vm.runInContext(src, ctx, { filename: String(a) });
    }
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(ROOT, "background.js"), "utf8"), ctx,
    { filename: "background.js" });
  return { ctx, store, requests };
}

const text = (body, status = 200) => ({ ok: status >= 200 && status < 300, status, text: async () => body });
const openphishOk = (url) =>
  url.includes("openphish") ? text("https://phish-one.example/login\n") : null;

(async () => {
  // --- 1. no key: no URLhaus request at all, and the gap is visible ---------
  {
    const w = makeWorker({ fetchImpl: (u) => openphishOk(u) || text("", 500) });
    await w.ctx.refreshBlocklist();
    w.requests.some((u) => /urlhaus/i.test(u))
      ? bad("a URLhaus request was made with no key: " + w.requests.join(", "))
      : ok("with no key, nothing is requested from URLhaus");
    const st = (w.store.blocklistStatus || {}).urlhaus || {};
    st.state === "needs-key"
      ? ok("the malware list is recorded as needs-key")
      : bad("URLhaus status with no key: " + JSON.stringify(st));
    ((w.store.blocklistStatus || {}).openphish || {}).state === "ok"
      ? ok("the phishing list still works without the key")
      : bad("openphish status: " + JSON.stringify((w.store.blocklistStatus || {}).openphish));
  }

  // --- 2. HTTP 410 is named as such, and fresh older data is kept ------------
  {
    const seed = {
      feedCache: { urlhaus: { hosts: ["malware-host.example"], urls: [], pages: [], at: Date.now() - 2 * DAY } }
    };
    const w = makeWorker({
      key: KEY, seed,
      fetchImpl: (u) => openphishOk(u) || text("Gone", 410)
    });
    await w.ctx.refreshBlocklist();
    const st = (w.store.blocklistStatus || {}).urlhaus || {};
    st.error === "HTTP 410" && st.httpStatus === 410
      ? ok("a retired address is recorded as HTTP 410, not \"empty response\"")
      : bad("410 recorded as: " + JSON.stringify(st));
    st.state === "stale" && st.lastSuccess === seed.feedCache.urlhaus.at && st.count === 1
      ? ok("two-day-old data is kept and reported stale")
      : bad("stale state wrong: " + JSON.stringify(st));
    (await w.ctx.blockSource("https://malware-host.example/x.exe", "")) === "feed"
      ? ok("the stale entries are still used")
      : bad("the stale entries were dropped");
  }

  // --- 3. the URLhaus CSV, read defensively ----------------------------------
  {
    const csv = [
      "################################################################",
      "# abuse.ch URLhaus Database Dump (CSV - recent URLs)            #",
      "# Last updated: 2026-11-30 10:00:00 (UTC)",
      "#",
      "# Terms Of Use: https://urlhaus.abuse.ch/api/",
      "# For questions please contact urlhaus [at] abuse.ch, thank you",
      "#",
      "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
      '"3001","2026-11-30 09:00:00","http://online-malware.example/a.exe","online","2026-11-30 09:00:00","malware_download","exe,\"\"quoted\"\"","https://urlhaus.abuse.ch/url/3001/","someone"',
      '"3002","2026-11-30 08:00:00","http://cleaned-up.example/b.exe","offline","","malware_download","exe","https://urlhaus.abuse.ch/url/3002/","someone"',
      '"3003","2026-11-30 07:00:00","https://bit.ly/MalWare1","online","","malware_download","","https://urlhaus.abuse.ch/url/3003/","someone"',
      ""
    ].join("\r\n");
    const w = makeWorker({ key: KEY, fetchImpl: (u) => openphishOk(u) || text(csv) });
    await w.ctx.refreshBlocklist();
    const st = (w.store.blocklistStatus || {}).urlhaus || {};
    st.state === "ok" && st.count === 2
      ? ok("the CSV export is read (2 online rows)")
      : bad("CSV status: " + JSON.stringify(st));
    (await w.ctx.blockSource("http://online-malware.example/a.exe", "")) === "feed"
      ? ok("an online row is blocked")
      : bad("an online CSV row was not blocked");
    (await w.ctx.blockSource("http://cleaned-up.example/b.exe", "")) === ""
      ? ok("an offline row is not (it is often a cleaned-up, innocent site)")
      : bad("an offline CSV row was blocked");
    (await w.ctx.blockSource("https://bit.ly/MalWare1", "")) === "feed" &&
    (await w.ctx.blockSource("https://bit.ly/other", "")) === ""
      ? ok("a shortener row is matched by its exact path, not the whole shortener")
      : bad("shortener row from the CSV matched wrongly");

    // The columns moved: the header says where the url is (here column 1,
    // not the usual 2) and where the status is.
    const moved = [
      "# id,url,dateadded,url_status",
      '"1","http://moved-column.example/x","2026-11-30","online"',
      '"2","http://moved-offline.example/x","2026-11-30","offline"'
    ].join("\n");
    const ids = w.ctx.bgFeedLines(moved);
    ids.length === 1 && ids[0] === "http://moved-column.example/x"
      ? ok("the url and url_status columns are found from the header")
      : bad("header-derived columns: " + JSON.stringify(ids));

    // No header at all: column 2 is the url, as URLhaus has always written it.
    const bare = '"9","2026-11-30","http://no-header.example/x","online"\n';
    JSON.stringify(w.ctx.bgFeedLines(bare)) === JSON.stringify(["http://no-header.example/x"])
      ? ok("with no header, column 2 is the url")
      : bad("no-header CSV: " + JSON.stringify(w.ctx.bgFeedLines(bare)));
  }

  // --- 4. a plain one-address-per-line body still works ----------------------
  {
    const plain = "# comment\nhttp://plain-one.example/a\nhttp://plain-two.example/b?x=1,2\n";
    const w = makeWorker({ key: KEY, fetchImpl: (u) => openphishOk(u) || text(plain) });
    await w.ctx.refreshBlocklist();
    (await w.ctx.blockSource("http://plain-one.example/", "")) === "feed" &&
    (await w.ctx.blockSource("http://plain-two.example/", "")) === "feed"
      ? ok("a plain list (with a comma inside an address) is read")
      : bad("plain-text fallback failed: " + JSON.stringify(w.store.blocklistStatus));
  }

  // --- 5. the key never lands in storage ------------------------------------
  {
    // A failure whose message quotes the address, as some network errors do.
    const w = makeWorker({
      key: KEY,
      seed: { feedCache: { [OLD_URLHAUS_URL]: { hosts: ["a.example"], urls: [], at: Date.now() } } },
      fetchImpl: (u) => {
        if (u.includes("openphish")) return text("https://phish-one.example/\n");
        throw new Error("net::ERR_FAILED loading " + u);
      }
    });
    await w.ctx.refreshBlocklist();
    const all = JSON.stringify(w.store);
    const st = (w.store.blocklistStatus || {}).urlhaus || {};
    !all.includes(KEY)
      ? ok("the key appears nowhere in storage, keys or values")
      : bad("the key leaked into storage: " + all.slice(0, 300));
    /<key>/.test(st.error || "")
      ? ok("an error that quoted the address is kept, with the key redacted")
      : bad("error not redacted as expected: " + JSON.stringify(st));
    w.requests.some((u) => u === "https://urlhaus-api.abuse.ch/v2/files/exports/" + KEY + "/recent.csv")
      ? ok("the key goes in the address path, where abuse.ch expects it")
      : bad("URLhaus address wrong: " + w.requests.join(", "));
    Object.keys(w.store.blocklistStatus || {}).sort().join() === "openphish,urlhaus" &&
    Object.keys(w.store.feedCache || {}).every((k) => k === "openphish" || k === "urlhaus")
      ? ok("status and cache are keyed by feed id, never by address")
      : bad("storage keys: " + JSON.stringify(Object.keys(w.store.feedCache || {})));

    // A key that is not a plain token is not pasted into an address at all.
    const odd = makeWorker({ key: "abc/../../evil?x=", fetchImpl: (u) => openphishOk(u) || text("", 500) });
    await odd.ctx.refreshBlocklist();
    !odd.requests.some((u) => /urlhaus/.test(u)) &&
    ((odd.store.blocklistStatus || {}).urlhaus || {}).state === "needs-key"
      ? ok("a malformed key is treated as no key")
      : bad("a malformed key was used: " + odd.requests.join(", "));
  }

  // --- 6. a 1.1.x cache keyed by address migrates; unknown keys are dropped ---
  {
    const seed = {
      feedCache: {
        [OPENPHISH_URL]: { hosts: ["legacy-phish.example"], urls: [], at: Date.now() - DAY },
        [OLD_URLHAUS_URL]: { hosts: ["legacy-malware.example"], urls: [], at: Date.now() - DAY },
        "https://somewhere-else.example/list.txt": { hosts: ["unknown-feed.example"], urls: [], at: Date.now() }
      },
      // A 1.1.x status, keyed by address. Readers must not trip over it.
      blocklistStatus: { [OPENPHISH_URL]: { ok: true, at: Date.now(), count: 1 } }
    };
    const w = makeWorker({ seed });
    (await w.ctx.blockSource("https://legacy-phish.example/", "")) === "feed" &&
    (await w.ctx.blockSource("https://legacy-malware.example/", "")) === "feed"
      ? ok("an old install keeps its address-keyed data before the first refresh")
      : bad("legacy address-keyed cache was not read");
    (await w.ctx.blockSource("https://unknown-feed.example/", "")) === ""
      ? ok("data under an unknown key is never used")
      : bad("an unknown feed key was unioned into the blocklist");
    const w2 = makeWorker({ seed, fetchImpl: () => text("", 503) });
    await w2.ctx.refreshBlocklist();
    const keys = Object.keys(w2.store.feedCache || {}).sort().join();
    keys === "openphish,urlhaus"
      ? ok("a refresh renames the cache to feed ids and drops the unknown key")
      : bad("migrated cache keys: " + keys);
    ((w2.store.blocklistStatus || {}).openphish || {}).state === "stale"
      ? ok("the migrated data counts as the feed's last success")
      : bad("migrated status: " + JSON.stringify(w2.store.blocklistStatus));
  }

  // --- 7. data older than 14 days is not used, and says so ------------------
  {
    const old = Date.now() - 20 * DAY;
    const seed = {
      feedCache: { openphish: { hosts: ["old-phish.example"], urls: [], pages: [], at: old } }
    };
    const w = makeWorker({ seed });
    (await w.ctx.blockSource("https://old-phish.example/", "")) === ""
      ? ok("20-day-old data is not used, even before a refresh")
      : bad("expired data was used on load");
    const w2 = makeWorker({ seed, fetchImpl: () => text("", 503) });
    await w2.ctx.refreshBlocklist();
    const st = (w2.store.blocklistStatus || {}).openphish || {};
    st.state === "expired" && st.lastSuccess === old && st.count === 0 && st.httpStatus === 503
      ? ok("a failed refresh over old data reports it expired, with the HTTP status")
      : bad("expired status: " + JSON.stringify(st));
    (await w2.ctx.blockSource("https://old-phish.example/", "")) === ""
      ? ok("...and the old entries stay unused after the refresh")
      : bad("expired data was used after a refresh");

    // The old single-blob format is held to the same limit. It only counts on
    // an install that never had a per-feed cache, where blocklistUpdated is
    // still the blob's own date.
    const blobOld = makeWorker({ seed: { blocklistHosts: ["blob.example"], blocklistUpdated: old } });
    const blobNew = makeWorker({ seed: { blocklistHosts: ["blob.example"], blocklistUpdated: Date.now() - DAY } });
    const blobWithCache = makeWorker({
      seed: {
        blocklistHosts: ["blob.example"], blocklistUpdated: Date.now(),
        feedCache: { openphish: { hosts: ["x.example"], urls: [], pages: [], at: Date.now() } }
      }
    });
    (await blobOld.ctx.blockSource("https://blob.example/", "")) === "" &&
    (await blobNew.ctx.blockSource("https://blob.example/", "")) === "feed" &&
    (await blobWithCache.ctx.blockSource("https://blob.example/", "")) === ""
      ? ok("the legacy blob is used only while fresh, and only with no per-feed cache")
      : bad("legacy blob age rule wrong");
    const blobGone = makeWorker({
      seed: { blocklistHosts: ["blob.example"], blocklistUpdated: Date.now() - DAY },
      fetchImpl: (u) => openphishOk(u) || text("", 500)
    });
    await blobGone.ctx.refreshBlocklist();
    !("blocklistHosts" in blobGone.store)
      ? ok("the legacy blob is removed once a feed succeeds")
      : bad("the legacy blob outlived a successful refresh");
  }

  // --- 8. a never-successful feed is "failed", not silently fine -------------
  {
    const w = makeWorker({ key: KEY, fetchImpl: (u) => openphishOk(u) || text("", 401) });
    await w.ctx.refreshBlocklist();
    const st = (w.store.blocklistStatus || {}).urlhaus || {};
    st.state === "failed" && st.httpStatus === 401 && st.lastSuccess === 0 && typeof st.checkedAt === "number"
      ? ok("a feed that never worked is reported failed, with its status code")
      : bad("never-worked status: " + JSON.stringify(st));
    const empty = makeWorker({ key: KEY, fetchImpl: (u) => openphishOk(u) || text("# nothing\n") });
    await empty.ctx.refreshBlocklist();
    ((empty.store.blocklistStatus || {}).urlhaus || {}).error === "empty response"
      ? ok("a body with no addresses is still called an empty response")
      : bad("empty body: " + JSON.stringify(empty.store.blocklistStatus));
  }

  // --- 9. entries on shared hosts name one page, never the site (C10) --------
  // On hosts that front many unrelated people (file hosting, paste sites,
  // shorteners) a feed entry used to lose its query, and a bare homepage was
  // kept. One listed old-style MediaFire link (?k3j2h1x9q) then put a "reported
  // by security researchers" warning on the MediaFire homepage and on every
  // other ?id link, and one listed paste flagged every raw.php paste.
  {
    const body = [
      "https://www.mediafire.com/?k3j2h1x9q",
      "https://pastebin.com/raw.php?i=AbCd1234",
      "https://bit.ly/",
      "https://bit.ly/PathOnly",
      "https://tinyurl.com/?",
      ""
    ].join("\n");
    const w = makeWorker({ fetchImpl: (u) => (u.includes("openphish") ? text(body) : text("", 500)) });
    await w.ctx.refreshBlocklist();
    const urls = ((w.store.feedCache || {}).openphish || {}).urls || [];
    const want = [
      "https://www.mediafire.com?k3j2h1x9q",
      "https://pastebin.com/raw.php?i=AbCd1234",
      "https://bit.ly/PathOnly"
    ];
    JSON.stringify(urls) === JSON.stringify(want)
      ? ok("shared-host entries keep their query, and bare homepages are dropped")
      : bad("stored shared-host entries: " + JSON.stringify(urls));
    const src = (u) => w.ctx.blockSource(u, "");
    (await src("https://www.mediafire.com/?k3j2h1x9q")) === "feed" &&
    (await src("https://www.mediafire.com/?k3j2h1x9q#top")) === "feed"
      ? ok("the listed ?id link is blocked")
      : bad("the listed MediaFire link was not blocked");
    (await src("https://www.mediafire.com/")) === "" &&
    (await src("https://www.mediafire.com/?other")) === "" &&
    (await src("https://www.mediafire.com/file/abc/x.zip")) === ""
      ? ok("...but not the homepage, another ?id link, or another file")
      : bad("a listed MediaFire link spread to other pages");
    (await src("https://pastebin.com/raw.php?i=AbCd1234")) === "feed" &&
    (await src("https://pastebin.com/raw.php?i=Other999")) === "" &&
    (await src("https://pastebin.com/raw.php")) === ""
      ? ok("a listed paste flags that paste only, not every raw.php paste")
      : bad("a listed paste spread to other pastes");
    (await src("https://bit.ly/")) === "" && (await src("https://tinyurl.com/")) === ""
      ? ok("a listed shortener homepage flags nothing")
      : bad("a shortener homepage was blocked");
    (await src("https://bit.ly/PathOnly?utm_source=mail")) === "feed" &&
    (await src("https://bit.ly/Other")) === ""
      ? ok("an entry with no query still matches its link with tracking parameters added")
      : bad("a path-only shared-host entry no longer matches its own link");

    // A cache written before this change can still hold a bare homepage.
    const old = makeWorker({
      seed: {
        feedCache: {
          openphish: {
            hosts: [], pages: [], at: Date.now() - DAY,
            urls: ["https://www.mediafire.com", "https://pastebin.com/raw.php"]
          }
        }
      }
    });
    (await old.ctx.blockSource("https://www.mediafire.com/", "")) === "" &&
    (await old.ctx.blockSource("https://www.mediafire.com/?any", "")) === ""
      ? ok("an old cached homepage entry flags nothing")
      : bad("an old cached homepage entry still blocks the homepage");

    // The same old cache cut the query off a listed paste, so
    // "https://pastebin.com/raw.php" stood for raw.php?i=AbCd1234 and matched
    // every other paste until a refresh succeeded - for up to 14 days offline.
    (await old.ctx.blockSource("https://pastebin.com/raw.php?i=Innocent99", "")) === ""
      ? ok("an old cache's query-less shared-host link no longer flags other pastes")
      : bad("an upgraded install still flags every raw.php paste from its old cache");

    // Only links on shared hosts are dropped. Ordinary sites are stored and
    // matched by hostname, and those survive the upgrade untouched.
    const mixed = makeWorker({
      seed: {
        feedCache: {
          openphish: {
            hosts: ["phish-landing.example", "scam-shop.example"], pages: [], at: Date.now() - DAY,
            urls: ["https://pastebin.com/raw.php"]
          }
        }
      }
    });
    (await mixed.ctx.blockSource("https://scam-shop.example/checkout", "")) === "feed" &&
    (await mixed.ctx.blockSource("https://phish-landing.example/", "")) === "feed"
      ? ok("an old cache keeps every hostname it had")
      : bad("the upgrade dropped hostnames it had no reason to drop");

    // 1.0.0 stored a single blob instead of a per-feed cache, with the same
    // query-less shared-host links. An install upgrading straight from 1.0.0
    // reads it until a feed succeeds, so it gets the same rule.
    const blob = makeWorker({
      seed: {
        blocklistHosts: ["evil.top"], blocklistUrls: ["https://pastebin.com/raw.php"],
        blocklistUpdated: Date.now() - DAY
      }
    });
    (await blob.ctx.blockSource("https://pastebin.com/raw.php?i=Innocent99", "")) === "" &&
    (await blob.ctx.blockSource("https://evil.top/", "")) === "feed"
      ? ok("a 1.0.0 blob's query-less shared-host link flags nothing; its hostnames still count")
      : bad("an install upgrading from 1.0.0 flags every raw.php paste, or lost its hostnames");

    // A cache already in the current format keeps a shared-host link: the new
    // code only stores one without a query when the listed link had none.
    const current = makeWorker({
      seed: {
        feedCache: {
          openphish: {
            hosts: [], pages: [], at: Date.now() - DAY, v: 2,
            urls: ["https://pastebin.com/raw/AbCd1234"]
          }
        }
      }
    });
    (await current.ctx.blockSource("https://pastebin.com/raw/AbCd1234", "")) === "feed"
      ? ok("a current-format cache keeps its exact shared-host links")
      : bad("a current-format cache lost an exact shared-host link");
  }

  console.log(fails === 0
    ? "PASS - the scam lists fail loudly, age out, and never leak the key"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})();
