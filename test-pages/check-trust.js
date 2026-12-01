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
function makeWorker({ seed = {}, session = {}, feedBody = "" } = {}) {
  const store = JSON.parse(JSON.stringify(seed));
  const badge = []; // every chrome.action call, in order
  const L = { msg: null, updated: [], removed: [] };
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
        sendMessage: async () => {}, remove() {}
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
  return { ctx, store, session, badge, L, send, check };
}

const FORM = "https://docs.google.com/forms/d/e/1FAIpQLSc-phish/viewform";
const NEIGHBOUR = "https://docs.google.com/forms/d/e/1FAIpQLSc-honest/viewform";

(async () => {
  // --- 1. the page key ------------------------------------------------------
  {
    const { ctx } = makeWorker();
    const k = ctx.guardianTrustedPageKey;
    const cases = [
      ["HTTPS://Docs.Google.COM/Forms/d/AbC/?usp=sf#frag", "https://docs.google.com/Forms/d/AbC?usp=sf"],
      ["https://docs.google.com/", ""],
      ["https://docs.google.com", ""],
      ["https://docs.google.com/?", ""],
      ["https://docs.google.com/?q=1", "https://docs.google.com?q=1"],
      ["mailto:someone@example.com", ""],
      ["not a url", ""]
    ];
    const wrong = cases.filter(([i, want]) => k(i) !== want);
    wrong.length === 0
      ? ok("page keys: origin lowercased, path kept, query verbatim, no fragment, no homepage")
      : bad("page keys wrong: " + wrong.map(([i, w]) => i + " -> " + k(i) + " (want " + w + ")").join("; "));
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

    // Same page with a #fragment: still flagged. A new address: cleared.
    for (const f of w.L.updated) f(7, { url: scam + "#more" });
    await tick(); await tick();
    (await w.send({ type: "tabStatus", tabId: 7 }, POPUP)).flagged === true
      ? ok("a #fragment change keeps the flag")
      : bad("a #fragment change cleared the flag");
    for (const f of w.L.updated) f(7, { url: "https://www.example.org/" });
    await tick(); await tick();
    const after = await w.send({ type: "tabStatus", tabId: 7 }, POPUP);
    const lastText = set("text", 7).pop();
    after.flagged === false && lastText && lastText.text === "" && !("flag:7" in session)
      ? ok("navigating to a new address clears the flag and the badge")
      : bad("after navigation: " + JSON.stringify(after) + " " + JSON.stringify(lastText));

    // A load with no address given (no host permission for that site).
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 10));
    for (const f of w.L.updated) f(10, { status: "loading" });
    await tick(); await tick();
    (await w.send({ type: "tabStatus", tabId: 10 }, POPUP)).flagged === false
      ? ok("a load whose address Guardian cannot see clears the flag too")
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

    // Closing the tab forgets it.
    await w.send({ type: "scamDetected", source: "website", reason: "r", label: "x" }, page(scam, 12));
    for (const f of w.L.removed) f(12);
    await tick();
    (await w.send({ type: "tabStatus", tabId: 12 }, POPUP)).flagged === false && !("flag:12" in session)
      ? ok("closing the tab forgets the flag")
      : bad("a closed tab kept its flag");
  }

  console.log(fails === 0
    ? "PASS - reports reach exactly as far as they should, and only the person decides"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})();
