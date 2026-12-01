// Who may tell Guardian what, and how far a report reaches.
//
//   node test-pages/check-trust.js
//
// Written after the 1.2.0 security review, which found three things here:
//
//  - On a trusted host, the person's own report was ignored and every feed
//    entry was thrown away, so a phishing Google Form was never caught. But a
//    host-wide report there would be a false positive of its own (one bad form
//    must not put a warning on every Google Doc), so on trusted hosts reports
//    and feed entries name ONE PAGE.
//  - A scam page could click Guardian's own "dismiss" button with a script.
//    That hid the warning, softened future visits, WITHDREW the person's own
//    report of that site, and one load later could silence Guardian there for
//    good, without a single real click. The worker now checks who is asking.
//  - A page could remove its warning and nothing noticed. The worker now keeps
//    its own note of a warned tab and shows it on the toolbar button.
//
// Runs the real background.js in a sandbox, with no network.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);
const tick = () => new Promise((r) => setTimeout(r, 0));

const POPUP = { url: "chrome-extension://x/popup/popup.html", id: "x" };
const page = (url, tabId = 1, frameId = 0) =>
  ({ url, frameId, tab: { id: tabId, url: frameId === 0 ? url : "https://top.example/" }, id: "x" });

// The real worker. `session` can be shared between two workers to stand in
// for Chrome evicting the worker and starting a fresh one.
//
// `probe` stands in for the page scanner's top frame answering the worker's
// "guardianStillHere" question: it is called with (tabId, msg, options) and
// its return value (or throw) is what chrome.tabs.sendMessage gives back.
// Every call is recorded in `sent`. The default answers nothing, as a tab with
// no Guardian content script would.
function makeWorker({ seed = {}, session = {}, feedBody = "", probe } = {}) {
  const store = JSON.parse(JSON.stringify(seed));
  const badge = []; // every chrome.action call, in order
  const L = { msg: null, updated: [], removed: [] };
  const sent = [];
  let probeImpl = probe || (async () => undefined);
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    URL, URLSearchParams, structuredClone, AbortController,
    setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    fetch: async (url) => ({
      ok: true, status: 200,
      text: async () => (String(url).includes("openphish") ? feedBody : "")
    }),
    chrome: {
      runtime: {
        id: "x", getURL: (p) => "chrome-extension://x/" + (p || ""),
        getManifest: () => ({ name: "Guardian", version: "test" }),
        getPlatformInfo: (cb) => cb({}),
        onMessage: { addListener: (f) => { L.msg = f; } },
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
        session: {
          get: async (k) => {
            const out = {};
            for (const n of Array.isArray(k) ? k : [k]) if (n in session) out[n] = session[n];
            return JSON.parse(JSON.stringify(out));
          },
          set: async (o) => { Object.assign(session, JSON.parse(JSON.stringify(o))); },
          remove: async (k) => { for (const n of Array.isArray(k) ? k : [k]) delete session[n]; }
        }
      },
      alarms: { create() {}, onAlarm: { addListener() {} } },
      tabs: {
        onRemoved: { addListener: (f) => L.removed.push(f) },
        onUpdated: { addListener: (f) => L.updated.push(f) },
        sendMessage: (tabId, msg, opts) => {
          sent.push({ tabId, msg, opts });
          return probeImpl(tabId, msg, opts);
        },
        remove() {}
      },
      action: {
        setBadgeText: (o) => { badge.push(["text", o]); },
        setBadgeBackgroundColor: (o) => { badge.push(["color", o]); },
        setTitle: (o) => { badge.push(["title", o]); }
      },
      notifications: { create() {} }
    }
  };
  ctx.importScripts = function () {
    for (const a of arguments) {
      vm.runInContext(fs.readFileSync(path.join(ROOT, String(a)), "utf8"), ctx, { filename: String(a) });
    }
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(ROOT, "background.js"), "utf8"), ctx,
    { filename: "background.js" });

  // Send a message as `sender`, resolving with the answer (or a marker for
  // "no answer", which for these messages is itself a failure).
  const send = (msg, sender) => new Promise((resolve) => {
    let done = false;
    const t = setTimeout(() => { if (!done) { done = true; resolve({ __hung: true }); } }, 2000);
    const kept = L.msg(msg, sender, (v) => {
      if (done) return;
      done = true; clearTimeout(t); resolve(v);
    });
    if (kept !== true && !done) { done = true; clearTimeout(t); resolve({ __sync: true }); }
  });
  const check = async (href) => (await send({ type: "checkUrl", href }, page(href))).source;
  const setProbe = (fn) => { probeImpl = fn; };
  // Fire a tabs.onUpdated event and let the worker's probe settle.
  const updated = async (tabId, changeInfo) => {
    for (const f of L.updated) f(tabId, changeInfo);
    for (let i = 0; i < 8; i++) await tick();
  };
  const flagOf = (tabId) => send({ type: "tabStatus", tabId }, POPUP);
  return { ctx, store, session, badge, L, send, check, sent, setProbe, updated, flagOf };
}

// Every probe failure must be swallowed by the worker. An unhandled rejection
// in a service worker is noise in the person's error log at best.
let unhandled = 0;
process.on("unhandledRejection", () => { unhandled++; });

// The page scanner's top frame, still showing its warning at `href`.
const STILL_HERE = (href) => async (tabId, msg) =>
  msg && msg.type === "guardianStillHere" ? { flagged: true, href } : undefined;
// The warned document is gone (Chrome's own wording when nothing answers).
const GONE = async () => {
  throw new Error("Could not establish connection. Receiving end does not exist.");
};

const FORM = "https://docs.google.com/forms/d/e/1FAIpQLSc-phish/viewform";
const NEIGHBOUR = "https://docs.google.com/forms/d/e/1FAIpQLSc-honest/viewform";

(async () => {
  // --- 1. the page key ------------------------------------------------------
  {
    const { ctx } = makeWorker();
    // The worker's own copy (guardianTrustedPageKey) is gone: it now uses
    // the one in data/page-key.js, shared with the page scanner and the popup.
    const k = ctx.guardianPageKey;
    const cases = [
      ["HTTPS://Docs.Google.COM/Forms/d/AbC/?usp=sf#frag", "https://docs.google.com/Forms/d/AbC?usp=sf"],
      ["https://docs.google.com/", ""],
      ["https://docs.google.com", ""],
      ["https://docs.google.com/?", ""],
      ["https://docs.google.com/?q=1", "https://docs.google.com?q=1"],
      ["https://mail.google.com/mail/u/0/#inbox/FMfcgzScam", ""],
      // A trailing dot is the same host: it must not take Gmail out of the rule.
      ["https://mail.google.com./mail/u/0/#inbox/FMfcgzScam", ""],
      ["mailto:someone@example.com", ""],
      ["not a url", ""],
      // The trailing dot of a fully qualified name is the same host in the
      // key too: it used to stay in, so a report on the form did not cover
      // https://docs.google.com./forms/... (review audit).
      ["https://Docs.Google.com./forms/d/e/X/viewform?usp=sf_link", "https://docs.google.com/forms/d/e/X/viewform?usp=sf_link"],
      ["https://example.org.:8443/a/b", "https://example.org:8443/a/b"]
    ];
    const wrong = cases.filter(([i, want]) => k(i) !== want);
    typeof ctx.guardianTrustedPageKey === "undefined" && wrong.length === 0
      ? ok("page keys (shared): origin lowercased, path kept, query verbatim, no fragment, no homepage, no Gmail")
      : bad("page keys wrong: " + wrong.map(([i, w]) => i + " -> " + k(i) + " (want " + w + ")").join("; "));
    // The core key drops only what never names a page: share and campaign
    // tags, Google Forms pre-fills, a signed link's credentials, and the
    // parameters that carry the visitor's own email, by name. A query that
    // names the page stays. A first version decided by the number of path
    // segments, and one report of a Microsoft Form (ResponsePage.aspx?id=...)
    // became a report of every one; a second dropped any email-valued
    // parameter, and on PayPal donate, Calendar and Teams links that address
    // is the page.
    const core = ctx.guardianPageKeyCore;
    const coreCases = [
      ["https://docs.google.com/forms/d/e/X/viewform?usp=sf_link&entry.123=Bob&emailAddress=me%40example.com",
        "https://docs.google.com/forms/d/e/X/viewform"],
      ["https://storage.googleapis.com/bucket/login.html?X-Goog-Signature=abc&X-Goog-Date=1",
        "https://storage.googleapis.com/bucket/login.html"],
      ["https://forms.office.com/Pages/ResponsePage.aspx?id=PHISH&utm_source=mail",
        "https://forms.office.com/Pages/ResponsePage.aspx?id=PHISH"],
      ["https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=APP&login_hint=me%40example.com",
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=APP"],
      ["https://drive.google.com/open?id=ABC", "https://drive.google.com/open?id=ABC"],
      ["https://www.google.com/url?q=https://evil.example", "https://www.google.com/url?q=https://evil.example"],
      ["https://www.mediafire.com/?k3j2h1x9q", "https://www.mediafire.com?k3j2h1x9q"],
      ["https://docs.google.com/forms/d/e/X/viewform", "https://docs.google.com/forms/d/e/X/viewform"],
      ["https://www.paypal.com/donate?business=relief%40example.org&currency_code=USD",
        "https://www.paypal.com/donate?business=relief%40example.org&currency_code=USD"],
      ["https://calendar.google.com/calendar/u/0/r?cid=parish%40group.calendar.google.com",
        "https://calendar.google.com/calendar/u/0/r?cid=parish%40group.calendar.google.com"],
      ["https://teams.microsoft.com/l/chat/0/0?users=pat%40example.org",
        "https://teams.microsoft.com/l/chat/0/0?users=pat%40example.org"],
      // A homepage with nothing but a share tag keeps its full key, as before.
      ["https://www.google.com/?usp=sharing", "https://www.google.com?usp=sharing"],
      ["https://docs.google.com/", ""]
    ];
    const coreWrong = coreCases.filter(([i, want]) => core(i) !== want);
    coreWrong.length === 0 &&
    JSON.stringify(ctx.guardianPageKeysFor("https://docs.google.com/forms/d/e/X/viewform?usp=sf")) ===
      JSON.stringify(["https://docs.google.com/forms/d/e/X/viewform?usp=sf", "https://docs.google.com/forms/d/e/X/viewform"]) &&
    ctx.guardianPageKeysFor("https://www.google.com/?usp=sharing").length === 1
      ? ok("core keys drop only share tags, pre-fills, signatures and the visitor's own email")
      : bad("core keys wrong: " + coreWrong.map(([i, w]) => i + " -> " + core(i) + " (want " + w + ")").join("; "));
    ctx.bgPageScopedHost("storage.googleapis.com") && ctx.bgPageScopedHost("docs.google.com") &&
    ctx.bgPageScopedHost("mail.google.com") && ctx.bgPageScopedHost("docs.google.com.") &&
    !ctx.bgPageScopedHost("shop.example")
      ? ok("the worker's page-scoped hosts come from the shared rule")
      : bad("bgPageScopedHost disagrees with the shared rule");
  }

  // --- 2. feed entries on a trusted host are kept as single pages -----------
  {
    const w = makeWorker({
      feedBody: [FORM, "https://docs.google.com/", "https://github.com", "https://phish.example/x"].join("\n")
    });
    await w.ctx.refreshBlocklist();
    (await w.check(FORM)) === "feed"
      ? ok("a listed page on a trusted host is blocked")
      : bad("a listed trusted page was not blocked");
    (await w.check(FORM + "#section")) === "feed"
      ? ok("...also with a #fragment on the address")
      : bad("a #fragment hid a listed trusted page");
    (await w.check(NEIGHBOUR)) === "" && (await w.check(NEIGHBOUR + "?usp=sf_link")) === ""
      ? ok("a neighbouring page on that trusted host is not")
      : bad("a feed entry on a trusted host spread to a neighbouring page");
    // The same listed page with text added after the "?" (Google adds
    // ?usp=sf_link to every shared form link; a phisher can add anything), or
    // with the trailing dot of a fully qualified name. Both used to hide it.
    (await w.check(FORM + "?usp=sf_link")) === "feed" &&
    (await w.check(FORM + "?email=victim%40example.com")) === "feed" &&
    (await w.check(FORM.replace("docs.google.com", "docs.google.com."))) === "feed"
      ? ok("...the listed page is still caught with a query added or a trailing dot")
      : bad("a query or a trailing dot hid a listed trusted page");
    // An entry listed WITH a query names only that exact query: it does not
    // spread to the rest of a query-routed endpoint.
    const q = makeWorker({ feedBody: [
      "https://drive.google.com/open?id=PHISH",
      "https://forms.office.com/Pages/ResponsePage.aspx?id=PHISH&utm_source=x",
      "https://docs.google.com/forms/d/e/SHARED/viewform?usp=sf_link"
    ].join("\n") });
    await q.ctx.refreshBlocklist();
    (await q.check("https://drive.google.com/open?id=PHISH")) === "feed" &&
    (await q.check("https://drive.google.com/open?id=HONEST")) === "" &&
    (await q.check("https://drive.google.com/open")) === "" &&
    (await q.check("https://forms.office.com/Pages/ResponsePage.aspx?id=PHISH")) === "feed" &&
    (await q.check("https://forms.office.com/Pages/ResponsePage.aspx?id=HONEST")) === ""
      ? ok("an entry whose query names the page matches that page only")
      : bad("a listed query-routed page spread to other ids");
    (await q.check("https://docs.google.com/forms/d/e/SHARED/viewform")) === "feed"
      ? ok("an entry listed with a share tag also matches the page without it")
      : bad("a feed entry's share tag hid the plain address");

    // The person's report of one Microsoft Form is about that form only.
    const ms = makeWorker();
    const PH = "https://forms.office.com/Pages/ResponsePage.aspx?id=PHISH";
    await ms.send({ type: "reportScam", hostname: "forms.office.com", url: PH + "&utm_source=mail" }, POPUP);
    JSON.stringify(ms.store.guardianUserBlocklist) === JSON.stringify([PH]) &&
    (await ms.check(PH)) === "you" &&
    (await ms.check("https://forms.office.com/Pages/ResponsePage.aspx?id=SCHOOL")) === ""
      ? ok("reporting one Microsoft Form stores that form and warns on no other")
      : bad("a Microsoft Form report: " + JSON.stringify(ms.store.guardianUserBlocklist));
    const pp = makeWorker();
    await pp.send({ type: "reportScam", hostname: "www.paypal.com",
      url: "https://www.paypal.com/donate?business=fake-relief%40example.net" }, POPUP);
    (await pp.check("https://www.paypal.com/donate?business=fake-relief%40example.net")) === "you" &&
    (await pp.check("https://www.paypal.com/donate?business=real-charity%40example.org")) === ""
      ? ok("reporting one fake PayPal donate page warns on no real charity's")
      : bad("a PayPal donate report: " + JSON.stringify(pp.store.guardianUserBlocklist));
    // A trusted homepage reached with only a tracking tag can still be reported,
    // as in 1.2.0, and that report is about that exact address.
    const tag = makeWorker();
    const TAGGED = "https://free-grant.wordpress.com/?utm_source=sms&utm_campaign=grant";
    const tr = await tag.send({ type: "reportScam", hostname: "free-grant.wordpress.com", url: TAGGED }, POPUP);
    tr.ok === true && (await tag.check(TAGGED)) === "you" &&
    (await tag.check("https://free-grant.wordpress.com/")) === ""
      ? ok("a homepage reached with only a tracking tag can still be reported, exactly")
      : bad("tagged homepage report: " + JSON.stringify(tr));
    (await w.check("https://docs.google.com/")) === "" && (await w.check("https://github.com/")) === ""
      ? ok("a trusted homepage in a feed is never blocked")
      : bad("a trusted homepage was blocked");
    const pages = (w.store.feedCache.openphish || {}).pages || [];
    pages.length === 1 && pages[0] === FORM
      ? ok("the feed stores exactly the one trusted page, nothing host-wide")
      : bad("stored trusted pages: " + JSON.stringify(pages));
    (await w.check("https://phish.example/anything")) === "feed"
      ? ok("an untrusted feed host is still blocked site-wide, as before")
      : bad("ordinary feed host no longer blocked");
  }

  // --- 3. the person's reports: one page on trusted hosts, the site elsewhere -
  {
    const w = makeWorker();
    const r1 = await w.send({ type: "reportScam", hostname: "docs.google.com", url: FORM }, POPUP);
    r1.ok === true && r1.scope === "page"
      ? ok("a report on a trusted host is page-scoped")
      : bad("trusted report reply: " + JSON.stringify(r1));
    (await w.check(FORM)) === "you" && (await w.check(NEIGHBOUR)) === "" &&
    (await w.check("https://docs.google.com/document/d/x/edit")) === ""
      ? ok("...it blocks that page only, and says the person reported it")
      : bad("a trusted-host report blocked the wrong pages");
    const r2 = await w.send({ type: "reportScam", hostname: "docs.google.com", url: "https://docs.google.com/" }, POPUP);
    r2.ok === false && r2.reason === "trusted-root" && !(w.store.guardianUserBlocklist || []).includes("docs.google.com")
      ? ok("a trusted homepage cannot be reported")
      : bad("trusted homepage report: " + JSON.stringify(r2));
    const r3 = await w.send({ type: "reportScam", hostname: "login.bad-bank.example", url: "https://login.bad-bank.example/x" }, POPUP);
    r3.ok === true && r3.scope === "site" &&
    (await w.check("https://login.bad-bank.example/anything")) === "you" &&
    (await w.check("https://a.login.bad-bank.example/")) === "you"
      ? ok("a report on an ordinary host covers the whole site")
      : bad("untrusted report: " + JSON.stringify(r3));
    const r4 = await w.send({ type: "reportScam", hostname: "bit.ly", url: "https://bit.ly/AbC123" }, POPUP);
    r4.scope === "page" && (await w.check("https://bit.ly/AbC123")) === "you" &&
    (await w.check("https://bit.ly/Other99")) === ""
      ? ok("a report of one short link does not block the whole shortener")
      : bad("shortener report: " + JSON.stringify(r4));

    const s1 = await w.send({ type: "siteState", url: FORM }, POPUP);
    const s2 = await w.send({ type: "siteState", url: NEIGHBOUR }, POPUP);
    const s3 = await w.send({ type: "siteState", url: "https://login.bad-bank.example/y" }, POPUP);
    s1.state === "reported" && s1.scope === "page" && s1.host === "docs.google.com" &&
    s2.state === "none" && s2.scope === "page" &&
    s3.state === "reported" && s3.scope === "site"
      ? ok("siteState answers reported/none with the right scope")
      : bad("siteState: " + JSON.stringify([s1, s2, s3]));

    // Withdrawing undoes either kind.
    await w.send({ type: "withdrawReport", hostname: "docs.google.com", url: FORM }, POPUP);
    await w.send({ type: "withdrawReport", hostname: "login.bad-bank.example", url: "https://login.bad-bank.example/y" }, POPUP);
    const left = w.store.guardianUserBlocklist || [];
    (await w.check(FORM)) === "" && (await w.check("https://login.bad-bank.example/")) === "" &&
    left.length === 1 && left[0] === "https://bit.ly/AbC123"
      ? ok("withdrawing removes a page report and a site report, and nothing else")
      : bad("after withdrawing: " + JSON.stringify(left));
  }

  // --- 3b. the trailing dot, on ordinary hosts too -----------------------------
  // A report made at "prize.example." stored the dot; once matching dropped it,
  // that report stopped working (review of the follow-up change).
  {
    const w = makeWorker({ feedBody: ["https://feed-dot.example./x",
      "https://storage.googleapis.com/bucket-b/login.html", "https://bit.ly/3AbCdEf"].join(String.fromCharCode(10)) });
    await w.ctx.refreshBlocklist();
    await w.send({ type: "reportScam", hostname: "prize.example.", url: "https://prize.example./claim" }, POPUP);
    JSON.stringify(w.store.guardianUserBlocklist) === JSON.stringify(["prize.example"]) &&
    (await w.check("https://prize.example./claim")) === "you" &&
    (await w.check("https://prize.example/claim")) === "you" &&
    (await w.check("https://feed-dot.example/y")) === "feed" &&
    (await w.check("https://feed-dot.example./y")) === "feed"
      ? ok("a report or feed entry with a trailing dot matches both spellings, and is stored without it")
      : bad("trailing dot: " + JSON.stringify(w.store.guardianUserBlocklist));
    (await w.check("https://storage.googleapis.com./bucket-b/login.html")) === "feed" &&
    (await w.check("https://bit.ly./3AbCdEf")) === "feed"
      ? ok("...and a listed page on a shared host or a short link, reached with the dot")
      : bad("trailing dot: " + JSON.stringify(w.store.guardianUserBlocklist));
    const st = await w.send({ type: "siteState", url: "https://prize.example./claim" }, POPUP);
    await w.send({ type: "withdrawReport", hostname: "prize.example.", url: "https://prize.example./claim" }, POPUP);
    st.state === "reported" && (w.store.guardianUserBlocklist || []).length === 0 &&
    (await w.check("https://prize.example/claim")) === ""
      ? ok("...and it is shown as reported, and can be withdrawn, from the dotted address")
      : bad("dotted report state " + JSON.stringify(st) + ", left " + JSON.stringify(w.store.guardianUserBlocklist));

    // Entries 1.2.0 stored with the dot, or with a dotted page key, still count.
    const old = makeWorker({ seed: {
      guardianUserBlocklist: ["old-dot.example.", "https://docs.google.com./forms/d/e/OLDDOT/viewform"],
      guardianDismissals: { "soft-dot.example.": 2 }
    } });
    (await old.check("https://old-dot.example/a")) === "you" &&
    (await old.check("https://docs.google.com/forms/d/e/OLDDOT/viewform")) === "you" &&
    (await old.send({ type: "siteState", url: "https://soft-dot.example/" }, POPUP)).state === "quiet"
      ? ok("entries an earlier version stored with a trailing dot keep working")
      : bad("old dotted entries were dropped");
  }

  // --- 3c. upgrading tidies softenings that contradict a report ---------------
  {
    const w = makeWorker({ seed: {
      guardianUserBlocklist: ["reported.example", "https://docs.google.com/forms/d/e/R/viewform"],
      guardianDismissals: {
        "reported.example": 1, "login.reported.example": 1,
        "https://docs.google.com/forms/d/e/R/viewform": 1,
        "silenced.reported.example": 2, "other.example": 1
      }
    } });
    await w.ctx.bgDropSoftForReported();
    JSON.stringify(w.store.guardianDismissals) ===
      JSON.stringify({ "silenced.reported.example": 2, "other.example": 1 })
      ? ok("an upgrade drops level-1 softenings on what the person reported, and nothing else")
      : bad("after the upgrade tidy-up: " + JSON.stringify(w.store.guardianDismissals));

    const sub = makeWorker({ seed: { guardianDismissals: { "login.prize.example": 1, "prize.example.net": 1 } } });
    await sub.send({ type: "reportScam", hostname: "prize.example", url: "https://prize.example/claim" }, POPUP);
    JSON.stringify(sub.store.guardianDismissals) === JSON.stringify({ "prize.example.net": 1 }) &&
    (await sub.send({ type: "siteState", url: "https://login.prize.example/" }, POPUP)).state === "reported"
      ? ok("reporting a site takes back what was said about its subdomains, and nothing else")
      : bad("after reporting the site: " + JSON.stringify(sub.store.guardianDismissals));
  }

  // --- 4. soft / quiet, and who may change them -------------------------------
  {
    const w = makeWorker({ seed: { guardianUserAllowlist: ["old-trusted.example"] } });
    const host = "shop.example";
    const href = "https://shop.example/basket";
    await w.send({ type: "reportMistake", hostname: host, source: "website" }, page(href));
    (await w.send({ type: "siteState", url: href }, POPUP)).state === "none"
      ? ok("closing a warning on the page leaves the site as it was")
      : bad("an in-page dismissal changed the site: " + JSON.stringify(await w.send({ type: "siteState", url: href }, POPUP)));
    const soft = await w.send({ type: "softenSite", hostname: host, url: href }, POPUP);
    soft.ok === true && soft.scope === "site" &&
    (await w.send({ type: "siteState", url: href }, POPUP)).state === "soft"
      ? ok("\"This website is not a scam\" in the popup makes the site soft")
      : bad("softenSite: " + JSON.stringify(soft));
    const r = await w.send({ type: "silenceSite", hostname: host }, POPUP);
    r.ok === true && (await w.send({ type: "siteState", url: href }, POPUP)).state === "quiet"
      ? ok("silencing from the popup makes it quiet")
      : bad("silenceSite: " + JSON.stringify(r));
    await w.send({ type: "softenSite", hostname: host, url: href }, POPUP);
    w.store.guardianDismissals[host] === 2
      ? ok("softening never lowers a silence the person chose")
      : bad("softening lowered a silence to " + w.store.guardianDismissals[host]);
    (await w.send({ type: "siteState", url: "https://old-trusted.example/" }, POPUP)).state === "quiet"
      ? ok("a site trusted under the old one-click rule reads as quiet")
      : bad("legacy allowlist not reported quiet");

    // A content script may ask none of these.
    const before = JSON.stringify(w.store);
    const fromPage = page("https://scam.example/");
    const refused = [];
    for (const m of [
      { type: "silenceSite", hostname: "scam.example" },
      { type: "softenSite", hostname: "scam.example", url: "https://scam.example/" },
      { type: "clearDismissals", hostname: host },
      { type: "reportScam", hostname: "innocent.example", url: "https://innocent.example/x" },
      { type: "withdrawReport", hostname: host, url: href },
      { type: "siteState", url: href },
      { type: "tabStatus", tabId: 1 }
    ]) {
      const a = await w.send(m, fromPage);
      if (!(a && a.ok === false && a.reason === "not-allowed")) refused.push(m.type + " -> " + JSON.stringify(a));
    }
    refused.length === 0 && JSON.stringify(w.store) === before
      ? ok("a content script cannot silence, soften, clear, report, withdraw or read state (not-allowed)")
      : bad("content script was obeyed: " + refused.join("; "));
    // A sender whose address merely CONTAINS the extension's address.
    const sneaky = await w.send({ type: "silenceSite", hostname: "scam.example" },
      page("https://scam.example/?chrome-extension://x/popup/popup.html"));
    sneaky.reason === "not-allowed"
      ? ok("an extension address inside a page's query does not pass for the popup")
      : bad("a page passed for the popup: " + JSON.stringify(sneaky));
  }

  // --- 5. what a content script's dismissal can and cannot do ----------------
  // The external review: an in-page "This is not a scam" closes the warning,
  // and any lasting change is made in the popup. It used to soften the next
  // warning on that site from inside the page, the one place the scam controls.
  {
    const href = "https://shop.example/basket";
    const dismiss = (extra = {}) =>
      Object.assign({ type: "reportMistake", hostname: "shop.example", source: "website" }, extra);
    const count = (w) => ((w.store.guardianDismissals || {})["shop.example"] || 0);

    const w = makeWorker();
    await w.send(dismiss(), page(href));
    await w.send(dismiss({ remember: true }), page(href));
    await w.send(dismiss({ remember: true, strong: true }), page(href));
    !w.store.guardianDismissals && (await w.send({ type: "siteState", url: href }, POPUP)).state === "none"
      ? ok("a top-frame dismissal records no softening, whatever it asks for")
      : bad("dismissal recorded from a content script: " + JSON.stringify(w.store.guardianDismissals));
    (w.store.mistakes || []).length === 3
      ? ok("every dismissal is still logged")
      : bad("mistakes logged: " + (w.store.mistakes || []).length);

    const others = [];
    for (const [sender, extra] of [
      [page(href, 1, 3), {}],
      [page("https://scam.example/"), {}],
      [page(href), { source: "email" }],
      [page("file:///C:/demo/reported.html"), { hostname: "guardian-demo-blocked-site.test", remember: true }]
    ]) {
      const o = makeWorker();
      await o.send(dismiss(extra), sender);
      if (o.store.guardianDismissals) others.push(JSON.stringify(o.store.guardianDismissals));
    }
    others.length === 0
      ? ok("nor from a sub-frame, another site's page, an email, or a file: demo page")
      : bad("ignored dismissals recorded: " + others.join("; "));

    const quiet = makeWorker({ seed: { guardianDismissals: { "shop.example": 2 } } });
    await quiet.send(dismiss(), page(href));
    count(quiet) === 2
      ? ok("a dismissal never lowers a silence the person chose")
      : bad("silence lowered to " + count(quiet));

    const rep = makeWorker({ seed: { guardianUserBlocklist: ["shop.example"] } });
    await rep.send(dismiss({ strong: true }), page(href));
    (rep.store.guardianUserBlocklist || []).includes("shop.example") && (await rep.check(href)) === "you"
      ? ok("a dismissal never removes the person's own report")
      : bad("a dismissal withdrew the report: " + JSON.stringify(rep.store.guardianUserBlocklist));
  }

  // --- 6. the toolbar badge ---------------------------------------------------
  {
    const session = {};
    const w = makeWorker({ session });
    const scam = "https://scam.example/pay";
    await w.send({ type: "scamDetected", source: "website", reason: "Fake virus alert", label: "x" }, page(scam, 7));
    const set = (kind, tab) => w.badge.filter(([k, o]) => k === kind && o.tabId === tab).map(([, o]) => o);
    const texts = set("text", 7);
    texts.length && texts[texts.length - 1].text === "!" &&
    set("color", 7).some((o) => o.color === "#b3261e") &&
    set("title", 7).some((o) => o.title === "Guardian warned you about this page")
      ? ok("a warning puts a red ! on that tab's toolbar button")
      : bad("badge calls: " + JSON.stringify(w.badge));
    const st = await w.send({ type: "tabStatus", tabId: 7 }, POPUP);
    st.flagged === true && st.reason === "Fake virus alert" && st.url === scam
      ? ok("tabStatus reports the warned tab")
      : bad("tabStatus: " + JSON.stringify(st));

    // The worker is evicted; a new one must still know.
    const w2 = makeWorker({ session });
    (await w2.send({ type: "tabStatus", tabId: 7 }, POPUP)).flagged === true
      ? ok("...even after the worker has been evicted and restarted")
      : bad("the tab flag did not survive a worker restart");

    // An advert sub-frame cannot flag a tab; a credential frame can.
    await w.send({ type: "scamDetected", source: "website", reason: "ad", label: "x" }, page("https://ads.example/", 8, 4));
    await w.send({ type: "scamDetected", source: "website", reason: "bitb", label: "x", credential: true }, page("https://evil.example/", 9, 4));
    (await w.send({ type: "tabStatus", tabId: 8 }, POPUP)).flagged === false &&
    (await w.send({ type: "tabStatus", tabId: 9 }, POPUP)).flagged === true
      ? ok("an advert frame cannot flag a page; a fake sign-in frame can")
      : bad("sub-frame flagging wrong");

    // Same page with a #fragment: the warned page still answers, so the flag
    // stays. A new address whose page cannot answer (a real navigation):
    // cleared.
    w.setProbe(STILL_HERE(scam + "#more"));
    await w.updated(7, { url: scam + "#more" });
    const frag = await w.flagOf(7);
    frag.flagged === true && frag.url === scam
      ? ok("a #fragment change keeps the flag, and the address it keeps has no #fragment")
      : bad("after a #fragment change: " + JSON.stringify(frag));
    w.setProbe(GONE);
    await w.updated(7, { url: "https://www.example.org/" });
    const after = await w.flagOf(7);
    const lastText = set("text", 7).pop();
    after.flagged === false && lastText && lastText.text === "" && !("flag:7" in session)
      ? ok("navigating to a new address clears the flag and the badge")
      : bad("after navigation: " + JSON.stringify(after) + " " + JSON.stringify(lastText));

    // A load with no address given (no host permission for that site). This
    // used to clear the flag the moment the load STARTED, which was wrong:
    // Chrome reports a sub-frame's load (an advert refreshing, an iframe the
    // page adds) the same way, so a warned page could wipe its own badge
    // without going anywhere (review finding C2). Now the load must finish,
    // and the warned page must fail to answer, before the flag goes.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 10));
    const sentBefore = w.sent.length;
    await w.updated(10, { status: "loading" });
    (await w.flagOf(10)).flagged === true && w.sent.length === sentBefore
      ? ok("a load starting with no address neither clears the flag nor asks anything")
      : bad("a bare status:loading still acts on the flag");
    await w.updated(10, { status: "complete" });
    (await w.flagOf(10)).flagged === false
      ? ok("...and when that load finishes on a page that cannot answer, the flag is cleared")
      : bad("a stale flag survived an unseen navigation");

    // The person closes the warning on the page. The review asked that this
    // leave the toolbar mark alone: the page can relabel that button or move
    // it under the person's mouse, and the mark is the part it cannot reach.
    // It goes when the person leaves the page, or says so in the popup.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: true }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: false }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "download-ad" }, page(scam, 11));
    const kept = (await w.send({ type: "tabStatus", tabId: 11 }, POPUP)).flagged;
    kept === true
      ? ok("closing the warning on the page leaves the toolbar flag")
      : bad("an in-page dismissal cleared the flag");
    const demo = "file:///C:/demo/reported.html";
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(demo, 14));
    await w.send({ type: "reportMistake", hostname: "", source: "website" }, page(demo, 14));
    (await w.flagOf(14)).flagged === true
      ? ok("...on a file: demo page too")
      : bad("a file: demo dismissal cleared the flag");

    // Closing the tab forgets it.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 12));
    for (const f of w.L.removed) f(12);
    await tick();
    (await w.send({ type: "tabStatus", tabId: 12 }, POPUP)).flagged === false && !("flag:12" in session)
      ? ok("closing the tab forgets the flag")
      : bad("a closed tab kept its flag");
  }

  // --- 7. dismissals on shared and trusted hosts name one page (C1) -----------
  // One "This is not a scam" on storage.googleapis.com/bucket-a used to be
  // stored under the bare hostname and quiet the warning for every other
  // bucket there, including a listed phishing page in someone else's.
  {
    const GCS = "storage.googleapis.com";
    const A = "https://storage.googleapis.com/bucket-a/page.html";
    const B = "https://storage.googleapis.com/other-bucket/login.html";
    const C = "https://storage.googleapis.com/bucket-c/index.html";
    const keyA = "https://storage.googleapis.com/bucket-a/page.html";
    const state = async (w, url) => (await w.send({ type: "siteState", url }, POPUP)).state;
    const soften = (url) => ({ type: "softenSite", hostname: GCS, url });

    const w = makeWorker();
    await w.send(soften(A + "#top"), POPUP);
    const d = w.store.guardianDismissals || {};
    d[keyA] === 1 && !(GCS in d) && Object.keys(d).length === 1
      ? ok("\"not a scam\" on a shared host is stored under that page's key, not the host")
      : bad("shared-host dismissal stored as " + JSON.stringify(d));
    (await state(w, A)) === "soft" && (await state(w, B)) === "none"
      ? ok("...it softens that page, and another bucket on the same host stays \"none\"")
      : bad("shared-host siteState: A=" + (await state(w, A)) + " B=" + (await state(w, B)));

    const home = makeWorker();
    const rh = await home.send(soften("https://storage.googleapis.com/"), POPUP);
    rh.ok === false && rh.reason === "trusted-root" && !home.store.guardianDismissals
      ? ok("a shared homepage cannot be softened (trusted-root)")
      : bad("homepage softening: " + JSON.stringify(rh) + " " + JSON.stringify(home.store.guardianDismissals));

    // Stored without the signed-link token, and still found with one.
    const tok = makeWorker();
    await tok.send(soften(A + "?X-Goog-Signature=secret"), POPUP);
    const td = tok.store.guardianDismissals || {};
    td[keyA] === 1 && !JSON.stringify(td).includes("secret") &&
    (await state(tok, A + "?X-Goog-Signature=other&X-Goog-Date=2")) === "soft" &&
    (await state(tok, A + "?version=2")) === "none"
      ? ok("...a signed link's credentials are not stored, and the page is found with others; other queries stay apart")
      : bad("token dismissal stored as " + JSON.stringify(td));

    // Whole-host entries left by earlier versions do not count on these hosts,
    // and page keys do not count on ordinary ones.
    const legacy = makeWorker({
      seed: {
        guardianDismissals: { [GCS]: 2, "docs.google.com": 2, "https://shop.example/basket": 2 },
        guardianUserAllowlist: [GCS, "docs.google.com"]
      }
    });
    (await state(legacy, B)) === "none" && (await state(legacy, FORM)) === "none" &&
    (await state(legacy, "https://shop.example/basket")) === "none"
      ? ok("old whole-host dismissals and trusts are ignored on page-scoped hosts, page keys on ordinary ones")
      : bad("legacy entries: " + [await state(legacy, B), await state(legacy, FORM),
          await state(legacy, "https://shop.example/basket")].join(","));

    // Silencing, from the popup: one page, never a homepage.
    const s = makeWorker({ seed: { guardianDismissals: { [keyA]: 1 } } });
    const r1 = await s.send({ type: "silenceSite", hostname: GCS, url: A }, POPUP);
    r1.ok === true && s.store.guardianDismissals[keyA] === 2 && !(GCS in s.store.guardianDismissals) &&
    (await state(s, A)) === "quiet" && (await state(s, B)) === "none"
      ? ok("silencing on a shared host silences that page only")
      : bad("shared silence: " + JSON.stringify(r1) + " " + JSON.stringify(s.store.guardianDismissals));
    const before = JSON.stringify(s.store);
    const r2 = await s.send({ type: "silenceSite", hostname: GCS, url: "https://storage.googleapis.com/" }, POPUP);
    const r3 = await s.send({ type: "silenceSite", hostname: "docs.google.com", url: "https://docs.google.com/" }, POPUP);
    const r4 = await s.send({ type: "silenceSite", hostname: GCS }, POPUP);
    [r2, r3, r4].every((r) => r.ok === false && r.reason === "trusted-root") && JSON.stringify(s.store) === before
      ? ok("a shared or trusted homepage (or no address at all) cannot be silenced: trusted-root")
      : bad("homepage silence: " + JSON.stringify([r2, r3, r4]));

    // Clearing and reporting take back exactly this page's dismissal.
    const c = makeWorker({
      seed: {
        guardianDismissals: { [keyA]: 2, [C]: 1, "shop.example": 2, "googleapis.com": 1 },
        guardianUserAllowlist: ["googleapis.com", "shop.example"]
      }
    });
    await c.send({ type: "clearDismissals", hostname: GCS, url: A }, POPUP);
    const cd = c.store.guardianDismissals;
    !(keyA in cd) && cd[C] === 1 && cd["shop.example"] === 2 && cd["googleapis.com"] === 1 &&
    c.store.guardianUserAllowlist.length === 2
      ? ok("\"warn me again\" on a shared host clears that page's dismissal and nothing else")
      : bad("clearDismissals on a shared host: " + JSON.stringify(c.store));
    await c.send({ type: "clearDismissals", hostname: "shop.example", url: "https://shop.example/basket" }, POPUP);
    !("shop.example" in c.store.guardianDismissals) && !c.store.guardianUserAllowlist.includes("shop.example") &&
    c.store.guardianDismissals[C] === 1
      ? ok("...and on an ordinary host clears the host's dismissal and old trust, as before")
      : bad("clearDismissals on an ordinary host: " + JSON.stringify(c.store));
    await c.send({ type: "reportScam", hostname: GCS, url: C }, POPUP);
    !(C in c.store.guardianDismissals) && c.store.guardianDismissals["googleapis.com"] === 1 &&
    (await state(c, C)) === "reported"
      ? ok("reporting a shared page takes back that page's dismissal only")
      : bad("reportScam on a shared host: " + JSON.stringify(c.store.guardianDismissals));
    await c.send({ type: "withdrawReport", hostname: GCS, url: C }, POPUP);
    (await state(c, C)) === "none" && c.store.guardianDismissals["googleapis.com"] === 1
      ? ok("withdrawing it returns the page to \"none\", with no dismissal invented")
      : bad("after withdrawing a shared report: " + (await state(c, C)));
  }

  // --- 8. Gmail can never be reported (C4) ----------------------------------
  // Gmail keeps every view after the "#", so a page key for the scam email
  // being read was the whole mailbox, and Guardian then called the person's
  // own inbox a scam.
  {
    const w = makeWorker({ seed: { guardianUserBlocklist: ["https://mail.google.com/mail/u/0"] } });
    const urls = [
      "https://mail.google.com/mail/u/0/#inbox/FMfcgzScamMessage",
      "https://mail.google.com/mail/u/0/",
      "https://mail.google.com/mail/u/1/?ui=2#search/x",
      "https://mail.google.com/"
    ];
    const replies = [];
    for (const url of urls) replies.push(await w.send({ type: "reportScam", hostname: "mail.google.com", url }, POPUP));
    const stored = (w.store.guardianUserBlocklist || []).filter((d) => d !== "https://mail.google.com/mail/u/0");
    replies.every((r) => r.ok === false && r.reason === "trusted-root") &&
    !stored.some((d) => d.startsWith("https://mail.google.com") || d === "mail.google.com")
      ? ok("reporting any Gmail address is refused (trusted-root) and stores nothing")
      : bad("Gmail report: " + JSON.stringify(replies) + " stored " + JSON.stringify(w.store.guardianUserBlocklist));
    (await w.check("https://mail.google.com/mail/u/0/#inbox")) === "" &&
    (await w.send({ type: "siteState", url: "https://mail.google.com/mail/u/0/#sent" }, POPUP)).state === "none"
      ? ok("...and a Gmail entry stored by an earlier version no longer marks the mailbox a scam")
      : bad("an old Gmail entry still blocks the mailbox");
  }

  // --- 9. the tab flag follows the warned document (C2, C9, C11) -------------
  {
    const scam = "https://scam.example/pay";
    const w = makeWorker({ probe: STILL_HERE(scam) });
    const top = (url, tabId, documentId) => Object.assign(page(url, tabId), { documentId });

    // Stored without its fragment, with the warned document's id.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, top(scam + "#victim@mail", 20, "doc-20"));
    const f20 = w.session["flag:20"] || {};
    f20.url === scam && f20.documentId === "doc-20" && (await w.flagOf(20)).url === scam
      ? ok("a flag keeps the address without its #fragment, and the top frame's document")
      : bad("stored flag: " + JSON.stringify(f20));

    // The page changes its own address without leaving (replaceState).
    w.setProbe(STILL_HERE("https://scam.example/thanks#x"));
    await w.updated(20, { url: "https://scam.example/thanks" });
    const probe = w.sent.filter((m) => m.tabId === 20).pop() || {};
    const st = await w.flagOf(20);
    probe.msg && probe.msg.type === "guardianStillHere" &&
    probe.opts && probe.opts.frameId === 0 && probe.opts.documentId === "doc-20" &&
    st.flagged === true && st.url === "https://scam.example/thanks"
      ? ok("a same-document address change keeps the flag, asked of that document, and the address follows it")
      : bad("probe " + JSON.stringify(probe) + " -> " + JSON.stringify(st));

    // Sub-frame loads report as the tab loading; the document is still there.
    const n = w.sent.length;
    await w.updated(20, { status: "loading" });
    await w.updated(20, { status: "complete" });
    (await w.flagOf(20)).flagged === true && w.sent.length === n + 1
      ? ok("a sub-frame load (loading, then complete) with the document alive keeps the flag")
      : bad("a sub-frame load cleared the flag");

    // The page answers that its warning is no longer up (the person dismissed it).
    w.setProbe(async () => ({ flagged: false, href: scam }));
    await w.updated(20, { status: "complete" });
    (await w.flagOf(20)).flagged === false && !("flag:20" in w.session)
      ? ok("a reply of flagged:false clears the flag")
      : bad("flagged:false kept the flag");

    // The document is gone: the call rejects, or throws, or nobody answers.
    let n2 = 0;
    for (const [name, fn] of [
      ["rejects", GONE],
      ["throws", () => { throw new Error("No tab with id"); }],
      ["answers nothing", async () => undefined]
    ]) {
      w.setProbe(STILL_HERE(scam));
      await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, top(scam, 30 + n2, "d" + n2));
      w.setProbe(fn);
      await w.updated(30 + n2, { status: "complete" });
      (await w.flagOf(30 + n2)).flagged === false
        ? ok("a probe that " + name + " clears the flag")
        : bad("a probe that " + name + " kept the flag");
      n2++;
    }

    // A fake sign-in frame's warning, when Chrome gives no tab address: the
    // url stays "" rather than one the worker invented, and the probe asks
    // THAT frame's document first. It used to ask only the page around it,
    // which cannot show the relayed warning when it is a trusted site (or one
    // the person softened), so the mark went at the first advert reload while
    // the frame was still warning.
    const frameSender = (tabId) => ({ url: "https://evil-login.example/frame", frameId: 5,
      documentId: "frame-doc", tab: { id: tabId }, id: "x" });
    w.setProbe(async (tabId, msg, opts) =>
      msg.type === "guardianStillHere" && opts && opts.frameId === 5 && opts.documentId === "frame-doc"
        ? { flagged: true, href: "https://evil-login.example/frame" }
        : msg.type === "guardianStillHere" ? { flagged: false, href: "https://trusted.example/" } : undefined);
    await w.send({ type: "scamDetected", source: "website", reason: "bitb", label: "x", credential: true },
      frameSender(40));
    const f40 = w.session["flag:40"] || {};
    f40.url === "" && f40.frameId === 5 && f40.documentId === "frame-doc" && f40.softenable === false
      ? ok("a sub-frame flag keeps url \"\", names its frame and document, and is not softenable")
      : bad("sub-frame flag: " + JSON.stringify(f40));
    await w.updated(40, { status: "loading" });
    await w.updated(40, { status: "complete" });
    const p40 = w.sent.filter((m) => m.tabId === 40 && m.msg.type === "guardianStillHere")[0] || {};
    const s40 = await w.flagOf(40);
    s40.flagged === true && s40.url === "" && p40.opts && p40.opts.frameId === 5 &&
    p40.opts.documentId === "frame-doc"
      ? ok("...an advert reload keeps it while that frame still warns, though the page around it does not")
      : bad("sub-frame flag after a load: " + JSON.stringify(s40) + " " + JSON.stringify(p40));

    // The frame is gone, but the page around it shows the relayed warning: kept,
    // and the page's address is learned from its answer.
    w.setProbe(async (tabId, msg, opts) =>
      msg.type !== "guardianStillHere" ? undefined
        : opts && opts.frameId === 5 ? GONE()
          : { flagged: true, href: "https://news.example/story#c" });
    await w.send({ type: "scamDetected", source: "website", reason: "bitb", label: "x", credential: true },
      frameSender(41));
    await w.updated(41, { status: "complete" });
    const s41 = await w.flagOf(41);
    s41.flagged === true && s41.url === "https://news.example/story"
      ? ok("...when the frame is gone, the page still showing the relayed warning keeps it")
      : bad("relayed fallback: " + JSON.stringify(s41));
    // Both gone or quiet: cleared.
    w.setProbe(async (tabId, msg, opts) =>
      msg.type !== "guardianStillHere" ? undefined
        : opts && opts.frameId === 5 ? GONE() : { flagged: false, href: "https://news.example/" });
    await w.send({ type: "scamDetected", source: "website", reason: "bitb", label: "x", credential: true },
      frameSender(42));
    await w.updated(42, { status: "complete" });
    (await w.flagOf(42)).flagged === false
      ? ok("...and with the frame gone and the page not warning, it is cleared")
      : bad("a sub-frame flag outlived its frame");

    // The page's own finding says whether the popup may offer "not a scam",
    // and the page is asked again when the popup opens (a password box may
    // have appeared since).
    let liveConclusive = false;
    w.setProbe(async (tabId, msg) =>
      msg.type === "guardianStillHere" ? { flagged: true, href: scam, conclusive: liveConclusive } : undefined);
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x", conclusive: false }, page(scam, 43));
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x", conclusive: true }, page(scam, 44));
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 45));
    (await w.flagOf(43)).softenable === true && (await w.flagOf(44)).softenable === false &&
    (await w.flagOf(45)).softenable === false
      ? ok("only a page's own, non-conclusive finding is softenable (missing means no)")
      : bad("softenable: " + [43, 44, 45].map((t) => w.session["flag:" + t] && w.session["flag:" + t].softenable));
    liveConclusive = true;
    (await w.flagOf(43)).softenable === false
      ? ok("...and not once the page asks for a password")
      : bad("a page that now asks for a password is still offered softening");
    w.setProbe(GONE);
    (await w.flagOf(43)).softenable === false
      ? ok("...and not when the page cannot be asked")
      : bad("softenable without the page's answer");

    // An old answer does not overrule a newer warning.
    let release;
    w.setProbe(async (tabId, msg) =>
      msg.type === "guardianStillHere" ? new Promise((r) => { release = r; }) : undefined);
    await w.send({ type: "scamDetected", source: "website", reason: "first", label: "x" }, top(scam, 50, "d50"));
    await w.updated(50, { status: "complete" });
    await new Promise((r) => setTimeout(r, 2));
    await w.send({ type: "scamDetected", source: "website", reason: "second", label: "x" }, top(scam, 50, "d50b"));
    release({ flagged: false });
    for (let i = 0; i < 8; i++) await tick();
    const s50 = await w.flagOf(50);
    s50.flagged === true && s50.reason === "second"
      ? ok("a late answer about an old warning does not clear a newer one")
      : bad("late probe answer: " + JSON.stringify(s50));

    await new Promise((r) => setTimeout(r, 10));
    unhandled === 0
      ? ok("no probe failure escapes as an unhandled rejection")
      : bad(unhandled + " unhandled rejection(s) from the probe");
  }

  // --- 10. the popup's "not a scam" answers take the "!" off the tab ---------
  {
    const scam = "https://scam.example/pay";
    const w = makeWorker({ seed: { guardianUserBlocklist: ["scam.example"] }, probe: STILL_HERE(scam) });
    const flag = (tabId) =>
      w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, tabId));
    await flag(60); await flag(61);
    await w.send({ type: "withdrawReport", hostname: "scam.example", url: scam, tabId: 60 }, POPUP);
    (await w.flagOf(60)).flagged === false && (await w.flagOf(61)).flagged === true
      ? ok("withdrawing a report with a tabId clears that tab's flag, and only that tab's")
      : bad("withdrawReport tab flag not cleared");

    await w.send({ type: "silenceSite", hostname: "scam.example", url: scam, tabId: 61 }, POPUP);
    (await w.flagOf(61)).flagged === false
      ? ok("silencing with a tabId clears that tab's flag")
      : bad("silenceSite tab flag not cleared");

    // The tab moved on while the popup was open: a decision about the old page
    // must not take the mark off the new one.
    const moved = "https://moved.example/next";
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(moved, 64));
    await w.send({ type: "silenceSite", hostname: "named.example", url: "https://named.example/", tabId: 64 }, POPUP);
    (await w.flagOf(64)).flagged === true
      ? ok("a decision about another page leaves this tab's flag alone")
      : bad("a decision about another page cleared the tab's flag");

    const other = "https://other.example/page";
    let steps = true;
    w.setProbe(async (tabId, msg) =>
      msg.type === "guardianSoftened" ? { softened: steps }
        : msg.type === "guardianStillHere" ? { flagged: true, href: other, conclusive: false } : undefined);
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x", conclusive: false }, page(other, 63));
    const so = await w.send({ type: "softenSite", hostname: "other.example", url: other, tabId: 63 }, POPUP);
    so.ok === true && !so.stillWarned && (await w.flagOf(63)).flagged === false
      ? ok("\"not a scam\" in the popup clears the tab's flag once the page has stepped down")
      : bad("softenSite tab flag: " + JSON.stringify(so));
    steps = false; // the page now asks for a password, and refuses
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x", conclusive: false }, page(other, 65));
    const so2 = await w.send({ type: "softenSite", hostname: "other.example", url: other, tabId: 65 }, POPUP);
    so2.ok === true && so2.stillWarned === true && (await w.flagOf(65)).flagged === true
      ? ok("...and keeps it, saying so, when the page refuses to step down")
      : bad("refused softening: " + JSON.stringify(so2));

    // A page that has frozen its own thread never answers; the popup's
    // question about the tab must still be answered, from the worker's note.
    w.setProbe(async (tabId, msg) => (msg.type === "guardianStillHere" ? new Promise(() => {}) : undefined));
    await w.send({ type: "scamDetected", source: "website", reason: "frozen", label: "x", conclusive: false }, page(other, 66));
    const t0 = Date.now();
    const fz = await w.flagOf(66);
    fz.flagged === true && fz.reason === "frozen" && fz.softenable === false && Date.now() - t0 < 1500
      ? ok("a frozen page still gets its red answer in the popup, promptly, with no softening offered")
      : bad("frozen page: " + JSON.stringify(fz) + " after " + (Date.now() - t0) + " ms");

    const gcs = "https://storage.googleapis.com/";
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(gcs, 62));
    const r = await w.send({ type: "silenceSite", hostname: "storage.googleapis.com", url: gcs, tabId: 62 }, POPUP);
    r.reason === "trusted-root" && (await w.flagOf(62)).flagged === true
      ? ok("a refused silence (trusted-root) leaves the flag alone")
      : bad("refused silence: " + JSON.stringify(r));
  }

  console.log(fails === 0
    ? "PASS - reports reach exactly as far as they should, and only the person decides"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})();
