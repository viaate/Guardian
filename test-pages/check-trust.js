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
      ["not a url", ""]
    ];
    const wrong = cases.filter(([i, want]) => k(i) !== want);
    typeof ctx.guardianTrustedPageKey === "undefined" && wrong.length === 0
      ? ok("page keys (shared): origin lowercased, path kept, query verbatim, no fragment, no homepage, no Gmail")
      : bad("page keys wrong: " + wrong.map(([i, w]) => i + " -> " + k(i) + " (want " + w + ")").join("; "));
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
    (await w.check(NEIGHBOUR)) === "" && (await w.check(FORM + "?other=1")) === ""
      ? ok("a neighbouring page on that trusted host is not")
      : bad("a feed entry on a trusted host spread to a neighbouring page");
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

  // --- 4. soft / quiet, and who may change them -------------------------------
  {
    const w = makeWorker({ seed: { guardianUserAllowlist: ["old-trusted.example"] } });
    const host = "shop.example";
    const href = "https://shop.example/basket";
    await w.send({ type: "reportMistake", hostname: host, source: "website", remember: true }, page(href));
    (await w.send({ type: "siteState", url: href }, POPUP)).state === "soft"
      ? ok("one dismissal makes the site soft")
      : bad("after one dismissal: " + JSON.stringify(await w.send({ type: "siteState", url: href }, POPUP)));
    const r = await w.send({ type: "silenceSite", hostname: host }, POPUP);
    r.ok === true && (await w.send({ type: "siteState", url: href }, POPUP)).state === "quiet"
      ? ok("silencing from the popup makes it quiet")
      : bad("silenceSite: " + JSON.stringify(r));
    (await w.send({ type: "siteState", url: "https://old-trusted.example/" }, POPUP)).state === "quiet"
      ? ok("a site trusted under the old one-click rule reads as quiet")
      : bad("legacy allowlist not reported quiet");

    // A content script may ask none of these.
    const before = JSON.stringify(w.store);
    const fromPage = page("https://scam.example/");
    const refused = [];
    for (const m of [
      { type: "silenceSite", hostname: "scam.example" },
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
      ? ok("a content script cannot silence, clear, report, withdraw or read state (not-allowed)")
      : bad("content script was obeyed: " + refused.join("; "));
    // A sender whose address merely CONTAINS the extension's address.
    const sneaky = await w.send({ type: "silenceSite", hostname: "scam.example" },
      page("https://scam.example/?chrome-extension://x/popup/popup.html"));
    sneaky.reason === "not-allowed"
      ? ok("an extension address inside a page's query does not pass for the popup")
      : bad("a page passed for the popup: " + JSON.stringify(sneaky));
  }

  // --- 5. what a content script's dismissal can and cannot do ----------------
  {
    const href = "https://shop.example/basket";
    const dismiss = (extra = {}) =>
      Object.assign({ type: "reportMistake", hostname: "shop.example", source: "website", remember: true }, extra);
    const count = (w) => ((w.store.guardianDismissals || {})["shop.example"] || 0);

    const w = makeWorker();
    await w.send(dismiss(), page(href));
    await w.send(dismiss({ strong: true }), page(href));
    await w.send(dismiss({ strong: true }), page(href));
    count(w) === 1
      ? ok("a top-frame dismissal reaches level 1, and never 2 (strong is ignored)")
      : bad("dismissal count from a content script: " + count(w));
    (w.store.mistakes || []).length === 3
      ? ok("every dismissal is still logged")
      : bad("mistakes logged: " + (w.store.mistakes || []).length);

    const sub = makeWorker();
    await sub.send(dismiss(), page(href, 1, 3));
    const cross = makeWorker();
    await cross.send(dismiss(), page("https://scam.example/"));
    const email = makeWorker();
    await email.send(dismiss({ source: "email" }), page(href));
    count(sub) === 0 && count(cross) === 0 && count(email) === 0
      ? ok("a sub-frame, another site's page, or an email dismissal records nothing")
      : bad("ignored dismissals counted: " + [count(sub), count(cross), count(email)]);

    const file = makeWorker();
    await file.send(dismiss({ hostname: "guardian-demo-blocked-site.test" }), page("file:///C:/demo/reported.html"));
    ((file.store.guardianDismissals || {})["guardian-demo-blocked-site.test"] || 0) === 1
      ? ok("a local file: demo page is exempt from the hostname match")
      : bad("file: demo dismissal not recorded");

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

    // The person says the page is fine, from the page itself.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "evil.example", source: "website", remember: true }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "download-ad", remember: false }, page(scam, 11));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: true }, page(scam, 11, 2));
    const kept = (await w.send({ type: "tabStatus", tabId: 11 }, POPUP)).flagged;
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: true }, page(scam, 11));
    const cleared = (await w.send({ type: "tabStatus", tabId: 11 }, POPUP)).flagged;
    kept === true && cleared === false
      ? ok("only a top-frame dismissal of this very page clears the flag")
      : bad("reportMistake clearing: kept=" + kept + " cleared=" + cleared);

    // ...with or without remember. A warning relayed into the page from a
    // fake sign-in frame is dismissed with remember:false (nothing may be
    // recorded against the site around it), and it must still clear the "!".
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 13));
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: false }, page(scam, 13, 2));
    await w.send({ type: "reportMistake", hostname: "evil.example", source: "website", remember: false }, page(scam, 13));
    const kept13 = (await w.flagOf(13)).flagged;
    delete w.store.guardianDismissals; // the remember:true one above recorded one
    await w.send({ type: "reportMistake", hostname: "scam.example", source: "website", remember: false }, page(scam, 13));
    kept13 === true && (await w.flagOf(13)).flagged === false && !w.store.guardianDismissals
      ? ok("a remember:false dismissal from the top frame of this site clears the flag, and records nothing")
      : bad("remember:false clearing: kept=" + kept13 + " dismissals=" + JSON.stringify(w.store.guardianDismissals));

    // A local file: demo page names no hostname of its own; it is exempt from
    // the match, as it is for recording.
    const demo = "file:///C:/demo/reported.html";
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(demo, 14));
    await w.send({ type: "reportMistake", hostname: "", source: "website", remember: false }, page(demo, 14));
    (await w.flagOf(14)).flagged === false
      ? ok("a file: demo page's dismissal clears its flag")
      : bad("a file: demo dismissal left the flag up");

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
    const dismiss = { type: "reportMistake", hostname: GCS, source: "website", remember: true };

    const w = makeWorker();
    await w.send(dismiss, page(A + "#top"));
    const d = w.store.guardianDismissals || {};
    d[keyA] === 1 && !(GCS in d) && Object.keys(d).length === 1
      ? ok("a dismissal on a shared host is stored under that page's key, not the host")
      : bad("shared-host dismissal stored as " + JSON.stringify(d));
    (await state(w, A)) === "soft" && (await state(w, B)) === "none"
      ? ok("...it softens that page, and another bucket on the same host stays \"none\"")
      : bad("shared-host siteState: A=" + (await state(w, A)) + " B=" + (await state(w, B)));

    const home = makeWorker();
    await home.send(dismiss, page("https://storage.googleapis.com/"));
    !home.store.guardianDismissals && (home.store.mistakes || []).length === 1
      ? ok("a dismissal on a shared homepage is logged but never remembered")
      : bad("homepage dismissal stored: " + JSON.stringify(home.store.guardianDismissals));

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
    // url stays "" rather than one the worker invented, the probe asks the
    // top frame (which shows the relayed warning), and the answer fills it in.
    w.setProbe(STILL_HERE("https://news.example/story#c"));
    await w.send({ type: "scamDetected", source: "website", reason: "bitb", label: "x", credential: true },
      { url: "https://evil-login.example/frame", frameId: 5, documentId: "frame-doc", tab: { id: 40 }, id: "x" });
    const f40 = w.session["flag:40"] || {};
    f40.url === "" && !("documentId" in f40)
      ? ok("a sub-frame flag with no tab address keeps url \"\" and no document")
      : bad("sub-frame flag: " + JSON.stringify(f40));
    await w.updated(40, { status: "loading" });
    await w.updated(40, { status: "complete" });
    const p40 = w.sent.filter((m) => m.tabId === 40).pop() || {};
    const s40 = await w.flagOf(40);
    s40.flagged === true && s40.url === "https://news.example/story" &&
    p40.opts && p40.opts.frameId === 0 && !("documentId" in p40.opts)
      ? ok("...a load in the page keeps it while the top frame still warns, and learns its address")
      : bad("sub-frame flag after a load: " + JSON.stringify(s40) + " " + JSON.stringify(p40));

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
