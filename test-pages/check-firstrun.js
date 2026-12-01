// The very first minutes of a brand-new install.
//
//   node test-pages/check-firstrun.js
//
// Nothing else covers this, and it is the state every single person starts in:
// chrome.storage completely empty, no feed downloaded yet, and - on a laptop
// opened at the wrong moment - no internet either. Every set the worker keeps
// in memory is null until something fills it, and a check arriving in that
// window used to read straight through one of them.
//
// The second half runs the same messages with storage failing outright. That
// is not a hypothetical: a handler whose promise rejects never calls
// sendResponse, the message port stays open, and whoever asked waits forever.
// That is exactly what "the AI checker just loads forever" looked like from
// the outside, so every handler is required to answer even when everything
// underneath it is broken.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);

// A promise that rejects with nothing to catch it IS the failure being hunted:
// in the worker it means sendResponse was never reached. Reported as a normal
// failure rather than a stack trace, so what broke is readable.
process.on("unhandledRejection", (e) => {
  bad("a handler rejected with nothing to catch it: " +
      String((e && e.message) || e));
});

// Every message a content script or the popup actually sends.
const MESSAGES = [
  { type: "checkUrl", href: "https://example.com/", hostname: "example.com" },
  { type: "checkHosts", urls: ["https://example.com/"] },
  { type: "checkUrlsEach", urls: ["https://example.com/a", "not a url", "javascript:1"] },
  { type: "aiCheck", title: "t", text: "x", hostname: "example.com" },
  { type: "portalStatus" },
  { type: "reportScam", hostname: "bad.example", url: "https://bad.example/x" },
  { type: "reportScam", hostname: "docs.google.com", url: "https://docs.google.com/" },
  { type: "reportScam", hostname: "mail.google.com", url: "https://mail.google.com/mail/u/0/#inbox/x" },
  // Since 1.2.x the popup also sends the page address (dismissals on trusted
  // and shared hosts name one page) and the tab (whose "!" these clear).
  { type: "withdrawReport", hostname: "bad.example", url: "https://bad.example/x", tabId: 1 },
  { type: "withdrawReport" },
  { type: "clearDismissals" },
  { type: "clearDismissals", hostname: "storage.googleapis.com", url: "https://storage.googleapis.com/b/x.html" },
  { type: "silenceSite", hostname: "x.example" },
  { type: "silenceSite", hostname: "x.example", url: "https://x.example/a", tabId: 1 },
  { type: "silenceSite", hostname: "storage.googleapis.com", url: "https://storage.googleapis.com/", tabId: 1 },
  { type: "siteState", url: "https://x.example/" },
  { type: "siteState" },
  { type: "tabStatus", tabId: 1 },
  { type: "reportMistake", hostname: "example.com", source: "website", remember: true },
  { type: "adOptOut", hostname: "x.example" },
  { type: "scamDetected", hostname: "bad.example", score: 9, text: "x", source: "website" }
];

// Messages only the popup may send. From a content script they must still
// ANSWER (with a refusal), or the content script would wait forever.
const POPUP_ONLY = ["reportScam", "withdrawReport", "clearDismissals",
  "silenceSite", "siteState", "tabStatus"];

// Who is asking. A content script reports the page it runs in; the popup
// reports an address inside the extension.
const CONTENT = { tab: { id: 1, url: "https://example.com/" }, frameId: 0, url: "https://example.com/" };
const POPUP = { url: "chrome-extension://x/popup/popup.html" };

function makeWorker({ storageFails }) {
  const store = {};
  const explode = () => { throw new Error("storage unavailable"); };
  const ctx = {
    console: { log() {}, warn() {}, error() {} },
    URL, URLSearchParams, structuredClone, AbortController,
    Promise, Date, Math, JSON, Object, Set, Map, Array, String, Number, RegExp, Error,
    setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    fetch: async () => { throw new Error("offline"); },
    chrome: {
      runtime: {
        id: "x", lastError: null, getURL: (p) => "chrome-extension://x/" + (p || ""),
        getManifest: () => ({ name: "Guardian", version: "test" }),
        getPlatformInfo: (cb) => cb({}),
        onMessage: { addListener: (f) => { ctx.__msg = f; } },
        onInstalled: { addListener: (f) => { ctx.__install = f; } },
        onStartup: { addListener() {} }, onConnect: { addListener() {} }
      },
      storage: {
        local: {
          get: storageFails ? async () => explode() : async (k) => {
            const keys = Array.isArray(k) ? k : [k];
            const out = {};
            for (const n of keys) if (n in store) out[n] = store[n];
            return out;
          },
          set: storageFails ? async () => explode() : async (o) => { Object.assign(store, o); },
          remove: async () => {}
        },
        session: { get: async () => ({}), set: async () => {}, remove: async () => {} }
      },
      alarms: { create() {}, onAlarm: { addListener() {} } },
      tabs: {
        query: async () => [], sendMessage: async () => {},
        onRemoved: { addListener() {} }, onUpdated: { addListener() {} }, create() {}
      },
      action: { setBadgeText() {}, setBadgeBackgroundColor() {}, setTitle() {} },
      notifications: { create() {}, onClicked: { addListener() {} } },
      scripting: { executeScript: async () => [] },
      webNavigation: { onCommitted: { addListener() {} } },
      declarativeNetRequest: { updateDynamicRules: async () => {} }
    }
  };
  ctx.self = ctx;
  ctx.globalThis = ctx;
  ctx.importScripts = function () {
    for (const a of arguments) {
      vm.runInContext(fs.readFileSync(path.join(ROOT, String(a)), "utf8"), ctx,
        { filename: String(a) });
    }
  };
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(ROOT, "background.js"), "utf8"), ctx,
    { filename: "background.js" });
  return ctx;
}

// An answer, or a timeout standing in for the caller waiting forever.
function ask(ctx, msg, sender) {
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) { settled = true; resolve({ hung: true }); }
    }, 2000);
    const kept = ctx.__msg(msg, sender || CONTENT, (v) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ value: v });
    });
    // A handler that does not keep the port open must not be waited on.
    if (kept !== true && !settled) {
      settled = true;
      clearTimeout(timer);
      resolve({ sync: true });
    }
  });
}

(async () => {
  // --- a clean, empty, offline install ------------------------------------
  let ctx;
  try {
    ctx = makeWorker({ storageFails: false });
    ok("the worker loads with completely empty storage");
  } catch (e) {
    bad("the worker threw on load: " + e.message);
    console.log("FAIL (" + fails + ")");
    process.exit(1);
  }

  try {
    await ctx.__install();
    ok("installing with no internet does not throw");
  } catch (e) {
    bad("the install handler threw while offline: " + e.message);
  }

  for (const msg of MESSAGES) {
    for (const [who, sender] of [["a content script", CONTENT], ["the popup", POPUP]]) {
      const r = await ask(ctx, msg, sender);
      if (r.hung) bad(msg.type + " from " + who + " never answered on a fresh install");
      if (who === "a content script" && POPUP_ONLY.includes(msg.type) &&
          !(r.value && r.value.reason === "not-allowed")) {
        bad(msg.type + " from a content script was not refused: " + JSON.stringify(r));
      }
    }
  }
  if (!fails) ok("all " + MESSAGES.length + " messages answer before any feed exists, from both senders");
  if (!fails) ok("the popup-only messages refuse a content script, and still answer");

  // Nothing may be judged a scam when the blocklist is empty.
  const empty = await ask(ctx, {
    type: "checkUrl", href: "https://example.com/", hostname: "example.com"
  });
  if (empty.value && empty.value.blocked) {
    bad("an ordinary site was reported blocked with an empty blocklist");
  } else {
    ok("an ordinary site is not blocked before the feeds arrive");
  }

  // --- the same, with storage broken underneath ----------------------------
  const broken = makeWorker({ storageFails: true });
  let hung = 0;
  for (const msg of MESSAGES) {
    for (const sender of [CONTENT, POPUP]) {
      const r = await ask(broken, msg, sender);
      if (r.hung) { hung++; bad(msg.type + " left the caller waiting when storage failed"); }
    }
  }
  if (!hung) ok("every message still answers when storage fails outright");

  console.log(fails === 0
    ? "PASS - a new install works from the first second, and nothing can hang"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})();
