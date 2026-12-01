// What the popup actually SAYS, run end to end against a stubbed browser.
//
//   node test-pages/check-popup-verdicts.js
//
// check-ui.js reads popup.js as text; this one runs it. The scripts popup.html
// loads are executed in a vm with a stub DOM and a stub chrome that answers
// each worker message the way a test case says it should. The answers below
// are then read off the stub DOM, exactly where the person would see them.
//
// Why it exists (external review, 1.2.0):
//   - a page the rules barely scored got a green "This page looks OK" when the
//     on-device AI did not answer, which on most computers is every time;
//   - an AI "safe" overrode a rules score of 4 or more, and a real phishing
//     page got green;
//   - on a trusted site the popup never asked about the person's own report;
//   - a page could delete its own warning and the popup knew nothing of it;
//   - a dead scam-list download was visible nowhere;
//   - "Report to Google" sent the full address, query string and all, without
//     saying so.
// And from the round-2 adversarial review (sections 7-13): a scam-looking
// iframe answering for the whole page, the flag lost after a #fragment, a
// password page called "quiet", undo actions that left the red answer up,
// Gmail reported as a whole mailbox, a dead list hidden behind "needs a key",
// the port missing from the Google preview, and focus lost after each action.
//
// Detection itself is NOT under test here. Where a case needs a particular
// rules score it replaces guardianAnalyze with a stub, so a change to the
// phrase lists can never make these cases pass or fail for the wrong reason.
// One case runs the real engine on an ordinary page as a control.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
process.chdir(ROOT);

let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);
const expect = (cond, pass, fail) => (cond ? ok(pass) : bad(fail));

const html = fs.readFileSync("popup/popup.html", "utf8");
const SCRIPTS = (html.match(/<script src="([^"]+)"/g) || [])
  .map((s) => s.match(/src="([^"]+)"/)[1])
  .map((s) => path.posix.normalize(path.posix.join("popup", s)));

// Every element with an id, and whether popup.html starts it hidden.
const ELEMENTS = [];
for (const m of html.matchAll(/<([a-z0-9]+)\b([^>]*)\bid="([^"]+)"([^>]*)>/g)) {
  ELEMENTS.push({
    tag: m[1], id: m[3], hidden: /\shidden(\s|$|=)/.test(" " + m[2] + " " + m[4] + " ")
  });
}

// English strings, to say which answer is on screen.
const sctx = { navigator: { language: "en" } };
vm.createContext(sctx);
vm.runInContext(fs.readFileSync("data/strings.js", "utf8") +
  "\nglobalThis.EN = GUARDIAN_STRINGS.en; globalThis.T = guardianT;", sctx);
const EN = sctx.EN;
const T = (k, v) => sctx.T(k, v);
const KINDS = ["scam", "flagged", "ok", "partial", "careful", "signin", "remote",
               "links", "lookalike", "quiet", "quiet_page", "cant"];

// --- a stub DOM, just deep enough for popup.js ------------------------------
// The element that last took keyboard focus, as document.activeElement would.
let activeEl = null;
function makeEl(tag, id) {
  const listeners = {};
  let hidden = false;
  let disabled = false;
  const e = {
    tag, id: id || "", children: [], style: {}, attrs: {}, _text: "",
    className: "", checked: false,
    href: "", target: "", rel: "", focused: false,
    // As in Chrome: hiding or disabling the focused element drops the focus
    // to the page body. That is how every action here used to strand a
    // keyboard user.
    get hidden() { return hidden; },
    set hidden(v) { hidden = !!v; if (hidden && activeEl === e) activeEl = null; },
    get disabled() { return disabled; },
    set disabled(v) { disabled = !!v; if (disabled && activeEl === e) activeEl = null; },
    classList: { add() {}, remove() {}, contains: () => false },
    appendChild(c) { e.children.push(c); return c; },
    setAttribute(k, v) { e.attrs[k] = String(v); },
    getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
    addEventListener(type, f) { (listeners[type] = listeners[type] || []).push(f); },
    focus() { e.focused = true; activeEl = e; },
    // What a real click does: focus the button, run every listener, and let
    // the test wait for the async ones to finish.
    async click() {
      if (tag === "button") activeEl = e;
      await Promise.all((listeners.click || []).map((f) => f({ isTrusted: true })));
    },
    get textContent() { return e._text + e.children.map((c) => c.textContent).join(""); },
    set textContent(v) { e._text = String(v); e.children = []; },
    get innerHTML() { return ""; },
    set innerHTML(v) { throw new Error("the popup wrote innerHTML"); }
  };
  return e;
}

const find = (el, pred) => {
  if (pred(el)) return el;
  for (const c of el.children) {
    const f = find(c, pred);
    if (f) return f;
  }
  return null;
};

// --- one popup, opened on one tab ------------------------------------------
// opts.url        the tab's address
// opts.worker     { messageType: (msg) => reply } overriding the defaults
// opts.facts      what reading the page returns (executeScript)
// opts.analyze    a fixed rules result, or omitted for the real engine
// opts.storage    chrome.storage.local contents
// opts.pageReply  the TOP frame's answer to guardianCollect (undefined: silent)
// opts.subFrameReply  an iframe's answer. Without a frameId Chrome delivers to
//                 every frame and the first reply wins; the iframe is modelled
//                 as the one that answers first.
async function openPopup(opts) {
  const sent = [];
  const tabSent = [];
  activeEl = null;
  const els = {};
  for (const d of ELEMENTS) {
    els[d.id] = makeEl(d.tag, d.id);
    els[d.id].hidden = d.hidden;
  }
  const url = opts.url;
  const host = (() => { try { return new URL(url).hostname; } catch (e) { return ""; } })();
  const defaults = {
    checkUrl: () => ({ blocked: false, source: "" }),
    checkUrlsEach: () => ({ bad: [], badHosts: [] }),
    aiCheck: () => ({ verdict: "unknown" }),
    siteState: () => ({ state: "none", scope: "site", host }),
    tabStatus: () => ({ flagged: false, reason: "", url: "" })
  };
  const worker = Object.assign({}, defaults, opts.worker || {});
  const storage = Object.assign({}, opts.storage || {});
  const storageAsked = [];

  const ctx = {
    console, URL, Promise, Date, Math, JSON, Object, Set, Map, Array, String,
    Number, RegExp, Error,
    navigator: { language: "en" },
    // guardianAskPage's fallback timer: the stub tab always answers at once.
    setTimeout: () => 0, clearTimeout() {},
    document: {
      documentElement: { lang: "" },
      getElementById: (id) => els[id] || null,
      createElement: (tag) => makeEl(tag),
      createTextNode: (t) => { const n = makeEl("#text"); n.textContent = t; return n; }
    },
    chrome: {
      runtime: {
        id: "x", lastError: null,
        getManifest: () => ({ version: "test" }),
        getURL: (p) => "chrome-extension://x/" + (p || ""),
        sendMessage: async (msg) => {
          sent.push(msg);
          const h = worker[msg.type];
          return h ? h(msg) : undefined;
        }
      },
      tabs: {
        query: async () => [{ id: 7, url }],
        // chrome.tabs.sendMessage(tabId, message, options?, callback?)
        sendMessage: (tabId, msg, options, cb) => {
          if (typeof options === "function") { cb = options; options = undefined; }
          tabSent.push({ tabId, msg, options });
          const toTop = options && options.frameId === 0;
          const reply = toTop
            ? opts.pageReply
            : (opts.subFrameReply !== undefined ? opts.subFrameReply : opts.pageReply);
          if (cb) { cb(reply || undefined); return undefined; }
          return Promise.resolve();
        }
      },
      scripting: {
        executeScript: async () => [{ result: opts.facts || null }]
      },
      storage: {
        local: {
          get: async (k) => {
            const keys = Array.isArray(k) ? k : [k];
            storageAsked.push(...keys);
            const out = {};
            for (const n of keys) if (n in storage) out[n] = storage[n];
            return out;
          },
          set: async (o) => { Object.assign(storage, o); }
        }
      }
    }
  };
  vm.createContext(ctx);
  for (const f of SCRIPTS) {
    vm.runInContext(fs.readFileSync(f, "utf8"), ctx, { filename: f });
  }
  if (opts.analyze) {
    const fixed = opts.analyze;
    ctx.guardianAnalyze = () => Object.assign({ categories: [], reasons: [] }, fixed);
  }
  await settle();

  const answer = () => {
    const a = els.answer;
    if (a.hidden) return { kind: "", cls: a.className, text: "" };
    const main = a.children[0] ? a.children[0].textContent : "";
    const kind = KINDS.find((k) => EN["answer_" + k + "_main"] && main === T("answer_" + k + "_main")) || "?";
    return { kind, cls: a.className, text: a.textContent, main };
  };
  const press = async () => { await els["check-btn"].click(); await settle(); return answer(); };
  return {
    els, sent, tabSent, answer, press, storage, storageAsked, settle,
    focused: () => activeEl
  };
}

async function settle() {
  for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r));
}

const PAGE = "https://shop-example.test/account/update";
const facts = (text) => ({
  title: "Account", hostname: "shop-example.test", text,
  pwd: false, email: false, links: []
});
const MIN = 60 * 1000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

(async () => {
  // --- 1. verdicts (F4) -----------------------------------------------------
  console.log("verdicts");
  {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false }
    });
    const a = await p.press();
    expect(a.kind === "partial" && a.cls === "answer-partial",
      "weak rules + no AI answer -> 'no warning signs found' (not green)",
      "weak rules + no AI answer gave " + a.kind + " / " + a.cls);
  }
  {
    // Control on the REAL engine: an ordinary page, no model on the computer.
    const p = await openPopup({
      url: "https://bakery-example.test/menu",
      facts: {
        title: "Menu", hostname: "bakery-example.test",
        text: "Fresh bread every morning. Sourdough, rye and croissants. Open 7am to 3pm.",
        pwd: false, email: false, links: []
      },
      worker: { aiCheck: () => undefined }
    });
    const a = await p.press();
    expect(a.kind === "partial",
      "an ordinary page with the real engine and no AI -> partial, not green",
      "an ordinary page with no AI gave " + a.kind);
  }
  {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false },
      worker: { aiCheck: () => ({ verdict: "safe" }) }
    });
    const a = await p.press();
    expect(a.kind === "ok" && a.cls === "answer-ok",
      "weak rules + AI safe -> green OK",
      "weak rules + AI safe gave " + a.kind);
  }
  for (const score of [4, 5]) {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score, isScam: false },
      worker: { aiCheck: () => ({ verdict: "safe" }) }
    });
    const a = await p.press();
    expect(a.kind === "careful",
      "rules score " + score + " + AI safe -> careful (the AI cannot override it)",
      "rules score " + score + " + AI safe gave " + a.kind);
  }
  {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false },
      worker: { aiCheck: () => ({ verdict: "scam" }) }
    });
    const a = await p.press();
    expect(a.kind === "scam", "AI scam -> scam", "AI scam gave " + a.kind);
  }
  {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 9, isScam: true },
      worker: { aiCheck: () => ({ verdict: "safe" }) }
    });
    const a = await p.press();
    expect(a.kind === "scam", "rules scam -> scam, whatever the AI says",
      "rules scam gave " + a.kind);
  }
  {
    // A softened site still hears that something was found, as "quiet".
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 5, isScam: false },
      worker: { siteState: () => ({ state: "soft", scope: "site", host: "shop-example.test" }) }
    });
    const a = await p.press();
    expect(a.kind === "quiet", "a softened site with warning signs -> the quiet answer",
      "a softened site with warning signs gave " + a.kind);
    const p2 = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false },
      worker: { siteState: () => ({ state: "soft", scope: "site", host: "shop-example.test" }) }
    });
    const a2 = await p2.press();
    expect(a2.kind === "partial", "'partial' is not a warning, so it is not turned into 'quiet'",
      "a softened clean site gave " + a2.kind);
  }

  // --- 2. trusted hosts (F5) ------------------------------------------------
  console.log("trusted hosts");
  const FORM = "https://docs.google.com/forms/d/e/1FAIpQLexample/viewform";
  {
    const p = await openPopup({
      url: FORM,
      worker: { checkUrl: (m) => ({ blocked: m.href === FORM, source: "you" }) }
    });
    const a = await p.press();
    expect(a.kind === "scam",
      "a reported page on a trusted host -> scam",
      "a reported page on a trusted host gave " + a.kind);
    expect(a.text.includes(T("signal_reported_self")),
      "...and says the person reported it themselves",
      "the reported-by-you finding is missing: " + a.text);
    const asked = p.sent.find((m) => m.type === "checkUrl");
    expect(asked && asked.href === FORM, "the worker is asked about the exact page",
      "checkUrl was not sent with the page address");
  }
  {
    const p = await openPopup({ url: FORM });
    const a = await p.press();
    expect(a.kind === "ok", "an unreported page on a trusted host -> OK, as before",
      "an unreported trusted page gave " + a.kind);
  }

  // --- 3. the tab Guardian already warned about (F3) ------------------------
  console.log("already warned");
  const REASON = "This page is pretending to be a virus warning.";
  {
    const p = await openPopup({
      url: PAGE,
      worker: { tabStatus: (m) => ({ flagged: m.tabId === 7, reason: REASON, url: PAGE }) }
    });
    const a = p.answer();
    expect(a.kind === "flagged" && a.cls === "answer-scam" && a.text.includes(REASON),
      "a flagged tab shows the warning as soon as the popup opens",
      "a flagged tab opened to: " + JSON.stringify(a));
  }
  {
    const p = await openPopup({
      url: PAGE,
      worker: { tabStatus: () => ({ flagged: true, reason: REASON, url: "https://other.test/" }) }
    });
    const a = p.answer();
    expect(a.kind === "", "a flag for a different address is not shown",
      "an old flag followed the person to another page: " + a.kind);
  }
  {
    const p = await openPopup({ url: PAGE, worker: { tabStatus: () => undefined } });
    expect(p.answer().kind === "", "an older worker with no tabStatus shows nothing",
      "a missing tabStatus reply drew an answer");
  }

  // --- 4. report to Google --------------------------------------------------
  console.log("report to Google");
  const LEAKY = "https://login-verify.test/secure/verify?email=me%40example.com&token=abc#step2";
  {
    const p = await openPopup({
      url: LEAKY,
      worker: { reportScam: () => ({ ok: true, scope: "site" }) }
    });
    await p.els["report-btn"].click();
    await p.settle();
    const done = p.els["report-done"];
    const link = find(done, (e) => e.tag === "a");
    const sentUrl = link ? decodeURIComponent(link.href.split("?url=")[1] || "") : "";
    expect(link && sentUrl === "https://login-verify.test/secure/verify",
      "the Google link carries origin + path only",
      "the Google link sends: " + (link && link.href));
    expect(!/[?#]|email|token/.test(sentUrl), "no query string or fragment reaches Google",
      "the query or fragment leaks: " + sentUrl);
    expect(done.textContent.includes(
      T("popup_report_google_sends", { url: "login-verify.test/secure/verify" })),
      "the exact address Google will receive is shown before the click",
      "the preview line is missing: " + done.textContent);
    expect(done.textContent.includes(T("popup_report_done", { host: "login-verify.test" })),
      "a site-wide report says so", "the site-wide thank-you is missing");
    const msg = p.sent.find((m) => m.type === "reportScam");
    expect(msg && msg.url === LEAKY && msg.hostname === "login-verify.test",
      "reportScam carries hostname and url", "reportScam was sent as " + JSON.stringify(msg));
  }
  {
    const long = "https://login-verify.test/" + "a".repeat(120);
    const p = await openPopup({
      url: long, worker: { reportScam: () => ({ ok: true, scope: "page" }) }
    });
    await p.els["report-btn"].click();
    await p.settle();
    const pre = find(p.els["report-done"], (e) => e.className === "report-preview");
    const shown = pre ? pre.textContent : "";
    const addr = shown.slice(T("popup_report_google_sends", { url: "" }).length);
    expect(addr.endsWith("…") && addr.length <= 61,
      "a long address is cut to about 60 characters",
      "the preview is " + addr.length + " characters: " + addr);
    expect(p.els["report-done"].textContent.includes(
      T("popup_report_done_page", { host: "login-verify.test" })),
      "a page-only report says it covers this page",
      "the page-scope thank-you is missing");
  }
  {
    const p = await openPopup({
      url: LEAKY, worker: { reportScam: () => ({ ok: false, reason: "trusted-root" }) }
    });
    await p.els["report-btn"].click();
    await p.settle();
    expect(p.els["report-done"].textContent === T("popup_failed") &&
           !find(p.els["report-done"], (e) => e.tag === "a"),
      "a refused report says it did not work (no thank-you, no link)",
      "a refused report looked like success: " + p.els["report-done"].textContent);
  }
  {
    const p = await openPopup({ url: "https://www.google.com/" });
    expect(p.els["report-btn"].hidden,
      "the homepage of a trusted site offers no report button",
      "google.com's homepage offers to be reported");
  }

  // --- 5. scam-list status (F1) ---------------------------------------------
  console.log("scam-list status");
  const now = Date.now();
  const feedLine = async (blocklistStatus) => {
    const p = await openPopup({
      url: PAGE, storage: blocklistStatus === undefined ? {} : { blocklistStatus }
    });
    return p.els["feed-status"].textContent;
  };
  const urlhaus410 = {
    state: "failed", lastSuccess: 0, count: 0, httpStatus: 410,
    error: "HTTP 410", checkedAt: now
  };
  for (const [name, status, want] of [
    ["nothing stored", undefined, T("feeds_none")],
    ["both lists ok", {
      openphish: { state: "ok", lastSuccess: now - 5 * MIN, count: 10, checkedAt: now },
      urlhaus: { state: "ok", lastSuccess: now - 2 * HOUR - MIN, count: 10, checkedAt: now }
    }, T("feeds_ok", { age: T("age_hours", { n: 2 }) })],
    ["malware list needs a key", {
      openphish: { state: "ok", lastSuccess: now - 10 * MIN, count: 10, checkedAt: now },
      urlhaus: { state: "needs-key", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_setup", { name: T("feed_name_urlhaus"), age: T("age_minutes", { n: 10 }) })],
    ["malware list failing with HTTP 410", {
      openphish: { state: "ok", lastSuccess: now - DAY - MIN, count: 10, checkedAt: now },
      urlhaus: urlhaus410
    }, T("feeds_partial", { name: T("feed_name_urlhaus"), age: T("age_day") })],
    ["both stale", {
      openphish: { state: "stale", lastSuccess: now - 3 * DAY, count: 10, checkedAt: now },
      urlhaus: { state: "stale", lastSuccess: now - 5 * DAY, count: 10, checkedAt: now }
    }, T("feeds_stale", { age: T("age_days", { n: 3 }) })],
    // Changed in round 3: this used to expect feeds_none, "Scam lists have
    // not downloaded yet", which read as a list that is merely slow to start.
    // The malware list here has FAILED (HTTP 410); with no list usable, that
    // has to be said plainly.
    ["nothing usable, one list failing with HTTP 410", {
      openphish: { state: "never", lastSuccess: 0, count: 0, checkedAt: now },
      urlhaus: urlhaus410
    }, T("feeds_down")],
    // ...but lists that simply have not run yet are still "not downloaded yet".
    ["nothing has run yet", {
      openphish: { state: "never", lastSuccess: 0, count: 0, checkedAt: now },
      urlhaus: { state: "never", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_none")],
    // U11: the needs-key wording used to win over everything, so the only
    // working list could be expired or failing and the line said nothing.
    ["keyless build, phishing list expired", {
      openphish: { state: "expired", lastSuccess: now - 20 * DAY, count: 10, checkedAt: now },
      urlhaus: { state: "needs-key", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_down")],
    ["keyless build, phishing list failing", {
      openphish: { state: "failed", lastSuccess: 0, count: 0, checkedAt: now },
      urlhaus: { state: "needs-key", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_down")],
    ["keyless build, phishing list stale", {
      openphish: { state: "stale", lastSuccess: now - 3 * DAY, count: 10, checkedAt: now },
      urlhaus: { state: "needs-key", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_stale", { age: T("age_days", { n: 3 }) })],
    ["keyless build, phishing list not run yet", {
      openphish: { state: "never", lastSuccess: 0, count: 0, checkedAt: now },
      urlhaus: { state: "needs-key", lastSuccess: 0, count: 0, checkedAt: now }
    }, T("feeds_down")],
    ["both lists expired", {
      openphish: { state: "expired", lastSuccess: now - 20 * DAY, count: 10, checkedAt: now },
      urlhaus: { state: "expired", lastSuccess: now - 30 * DAY, count: 10, checkedAt: now }
    }, T("feeds_down")],
    ["a status saved by 1.1.x (keyed by URL)", {
      "https://openphish.com/feed.txt": { ok: true, at: now - HOUR, count: 300 },
      "https://urlhaus.abuse.ch/downloads/text_recent/": {
        ok: false, at: now - 70 * DAY, count: 0, error: "empty response"
      }
    }, T("feeds_none")],
    // An entry this version cannot read is left out, not counted as broken.
    ["an entry in a shape this version does not know", {
      openphish: { state: "ok", lastSuccess: now - HOUR - MIN, count: 10, checkedAt: now },
      urlhaus: { ok: false, at: now - 70 * DAY, error: "empty response" }
    }, T("feeds_ok", { age: T("age_hour") })],
    ["a status that is not even an object", "broken", T("feeds_none")]
  ]) {
    let got;
    try {
      got = await feedLine(status);
    } catch (e) {
      got = "threw: " + e.message;
    }
    expect(got === want, name + ": \"" + got + "\"",
      name + ": expected \"" + want + "\", got \"" + got + "\"");
  }

  // --- 6. site state and the silence control (F2/F5) ------------------------
  console.log("site state");
  const H = "shop-example.test";
  for (const [state, scope, note, button] of [
    ["none", "site", "", T("popup_report")],
    ["reported", "site", T("popup_reported_here", { host: H }), T("popup_report_undo")],
    ["reported", "page", T("popup_reported_here_page", { host: H }), T("popup_report_undo")],
    ["quiet", "site", T("popup_quiet_here", { host: H }), T("popup_quiet_undo")],
    ["soft", "site", T("popup_soft_here", { host: H }), T("popup_quiet_undo")]
  ]) {
    const p = await openPopup({
      url: PAGE, worker: { siteState: () => ({ state, scope, host: H }) }
    });
    const label = state + (state === "reported" ? "/" + scope : "");
    const noteEl = p.els["quiet-note"];
    const noteOk = note ? !noteEl.hidden && noteEl.textContent === note : noteEl.hidden;
    expect(noteOk && p.els["report-btn"].textContent === button,
      label + ": the right note and the right single action",
      label + ": note \"" + noteEl.textContent + "\", button \"" + p.els["report-btn"].textContent + "\"");
    const silenceShown = !p.els["silence-btn"].hidden;
    expect(silenceShown === (state === "soft"),
      label + (state === "soft" ? ": the silence control is offered" : ": no silence control"),
      label + ": the silence control is " + (silenceShown ? "shown" : "missing"));
    expect(p.els["silence-confirm"].hidden, label + ": no confirmation until asked",
      label + ": the confirmation is showing on open");
    const asked = p.sent.find((m) => m.type === "siteState");
    expect(asked && asked.url === PAGE && !p.storageAsked.includes("guardianUserBlocklist"),
      label + ": the state comes from the worker, not a second copy of its rules",
      label + ": the popup did not ask the worker for the state");
  }
  {
    // The confirm flow, through the real buttons.
    let state = "soft";
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state, scope: "site", host: H }),
        silenceSite: (m) => { if (m.hostname === H) state = "quiet"; return { ok: true }; }
      }
    });
    await p.els["silence-btn"].click();
    expect(!p.els["silence-confirm"].hidden && p.els["silence-btn"].hidden &&
           p.els["silence-confirm-text"].textContent === T("popup_silence_confirm", { host: H }),
      "pressing it asks first, naming the site",
      "pressing it did not show the confirmation");
    expect(!p.sent.some((m) => m.type === "silenceSite"), "nothing is silenced before 'yes'",
      "the site was silenced before the person confirmed");
    await p.els["silence-no"].click();
    expect(p.els["silence-confirm"].hidden && !p.els["silence-btn"].hidden &&
           !p.sent.some((m) => m.type === "silenceSite"),
      "'No' backs out and changes nothing", "'No' did not back out cleanly");
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await p.settle();
    const msg = p.sent.find((m) => m.type === "silenceSite");
    expect(msg && msg.hostname === H, "'Yes' sends silenceSite for this host",
      "'Yes' did not send silenceSite: " + JSON.stringify(msg));
    expect(p.els["report-done"].textContent === T("popup_silence_done", { host: H }),
      "...and says it is done", "no confirmation that it worked");
    expect(p.els["silence-btn"].hidden && p.els["silence-confirm"].hidden &&
           p.els["report-btn"].textContent === T("popup_quiet_undo"),
      "...then shows the quiet state, whose button is the undo",
      "after silencing, the popup did not re-render as quiet");
  }
  {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "soft", scope: "site", host: H }),
        silenceSite: () => ({ ok: false, reason: "not-allowed" })
      }
    });
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await p.settle();
    expect(p.els["report-done"].textContent === T("popup_failed") &&
           !p.els["silence-confirm"].hidden,
      "a refused silence says it did not work", "a refused silence looked like success");
  }
  {
    // The soft state's main button undoes the dismissal, and only that.
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "soft", scope: "site", host: H }),
        clearDismissals: () => ({ ok: true })
      }
    });
    await p.els["report-btn"].click();
    await p.settle();
    const types = p.sent.map((m) => m.type);
    expect(types.includes("clearDismissals") && !types.includes("reportScam") &&
           !types.includes("silenceSite") &&
           p.els["report-done"].textContent === T("popup_quiet_undone", { host: H }),
      "the soft state's main button clears the dismissal",
      "the soft state's main button sent " + types.join(", "));
  }
  {
    const p = await openPopup({
      url: FORM,
      worker: {
        siteState: () => ({ state: "reported", scope: "page", host: "docs.google.com" }),
        withdrawReport: () => ({ ok: true })
      }
    });
    await p.els["report-btn"].click();
    await p.settle();
    const msg = p.sent.find((m) => m.type === "withdrawReport");
    expect(msg && msg.url === FORM && msg.hostname === "docs.google.com",
      "withdrawing a page report sends the page address too",
      "withdrawReport was sent as " + JSON.stringify(msg));
  }

  // --- 7. which frame the popup asks (C5) ----------------------------------
  // An advert or widget iframe that reads like a scam is kept silent by
  // page-scan (a sub-frame may not warn about the page around it). Asked with
  // no frameId, that iframe's "scam" was the first - on a trusted site the
  // only - reply, and the popup called a legitimate page a scam.
  console.log("which frame is asked");
  const ADFRAME = {
    title: "Ad", hostname: "widget-cdn.example", text: "VIRUS DETECTED call now",
    score: 9, isScam: true, links: []
  };
  {
    const p = await openPopup({ url: "https://www.youtube.com/watch?v=abc", subFrameReply: ADFRAME });
    const a = await p.press();
    expect(a.kind === "ok",
      "a trusted page with a scam-looking iframe -> OK (the iframe is not asked)",
      "a trusted page with a scam-looking iframe gave " + a.kind);
    const asks = p.tabSent.filter((m) => m.msg.type === "guardianCollect");
    expect(asks.length > 0 && asks.every((m) => m.options && m.options.frameId === 0),
      "guardianCollect goes to frame 0 only",
      "guardianCollect was sent as " + JSON.stringify(asks.map((m) => m.options)));
  }
  {
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false },
      pageReply: { title: "Account", hostname: "shop-example.test", text: "Hello", isScam: false },
      subFrameReply: ADFRAME
    });
    const a = await p.press();
    expect(a.kind === "partial",
      "an ordinary page with a scam-looking iframe -> the top frame's answer",
      "an ordinary page with a scam-looking iframe gave " + a.kind);
  }
  {
    // Control: the top frame's own "scam" (a relayed fake-login warning sets
    // it) is still heard.
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 1, isScam: false },
      pageReply: { title: "Account", hostname: "shop-example.test", text: "", isScam: true }
    });
    const a = await p.press();
    expect(a.kind === "scam", "the top frame's own 'scam' still answers scam",
      "the top frame's 'scam' gave " + a.kind);
  }

  // --- 8. the flag survives a #fragment, and a sub-frame flag shows (C6/C9/U3-U5)
  console.log("flag across a fragment");
  for (const [name, flagUrl, tabUrl, want] of [
    ["the page then set #x", PAGE, PAGE + "#x", "flagged"],
    ["flagged at #a, now at #b", PAGE + "#a", PAGE + "#b", "flagged"],
    ["a fake-login sub-frame flag (no address)", "", PAGE, "flagged"],
    ["a different query is a different page", PAGE, PAGE + "?step=2", ""],
    ["a different page with the same fragment", PAGE + "#x", "https://other.test/#x", ""]
  ]) {
    const p = await openPopup({
      url: tabUrl,
      worker: { tabStatus: () => ({ flagged: true, reason: REASON, url: flagUrl }) }
    });
    const a = p.answer();
    expect(a.kind === want, name + " -> " + (want || "nothing"),
      name + ": opened to " + JSON.stringify(a.kind));
  }

  // --- 9. a password page is never "staying quiet" (U1) ---------------------
  // page-scan never softens a page with a password box: it shows the FULL
  // warning however often the site was dismissed. The popup used to answer
  // under it that Guardian was staying quiet.
  console.log("password pages are never softened");
  const pwdFacts = Object.assign(facts("Hello"), { pwd: true });
  for (const [name, state, opts] of [
    ["soft site, rules say scam", "soft", { facts: pwdFacts, analyze: { score: 9, isScam: true } }],
    ["silenced site, rules say scam", "quiet", { facts: pwdFacts, analyze: { score: 9, isScam: true } }],
    ["soft site, listed page", "soft", {
      facts: pwdFacts, analyze: { score: 0, isScam: false },
      worker: { checkUrl: () => ({ blocked: true, source: "feed" }) }
    }],
    ["soft site, the page says scam", "soft", {
      facts: pwdFacts, analyze: { score: 0, isScam: false },
      pageReply: { title: "x", hostname: "shop-example.test", text: "", isScam: true }
    }]
  ]) {
    const p = await openPopup(Object.assign({ url: PAGE }, opts, {
      worker: Object.assign({
        siteState: () => ({ state, scope: "site", host: "shop-example.test" })
      }, opts.worker || {})
    }));
    const a = await p.press();
    expect(a.kind === "scam", "password page, " + name + " -> scam, not quiet",
      "password page, " + name + " gave " + a.kind);
  }
  {
    // Control: without a password box the dismissal is honoured, as before.
    const p = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 9, isScam: true },
      worker: { siteState: () => ({ state: "soft", scope: "site", host: "shop-example.test" }) }
    });
    const a = await p.press();
    expect(a.kind === "quiet", "no password box, soft site, rules say scam -> quiet",
      "no password box on a soft site gave " + a.kind);
  }

  // --- 10. what the undo actions send, and the flag they take back (U2) -----
  console.log("undo actions");
  {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "reported", scope: "site", host: H }),
        tabStatus: () => ({ flagged: true, reason: REASON, url: PAGE }),
        withdrawReport: () => ({ ok: true })
      }
    });
    expect(p.answer().kind === "flagged", "(a reported, flagged tab opens red)",
      "the reported tab did not open red");
    await p.els["report-btn"].click();
    await p.settle();
    const msg = p.sent.find((m) => m.type === "withdrawReport");
    expect(msg && msg.hostname === H && msg.url === PAGE && msg.tabId === 7,
      "withdrawReport carries hostname, url and tabId",
      "withdrawReport was sent as " + JSON.stringify(msg));
    expect(p.answer().kind === "" && p.els.answer.hidden,
      "...and the red 'Guardian warned you' answer goes with the report",
      "after withdrawing, the popup still shows " + p.answer().kind);
    expect(p.focused() === p.els["report-done"],
      "...and focus moves to the outcome", "focus after withdrawing is on " +
        (p.focused() && p.focused().id));
  }
  {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "reported", scope: "site", host: H }),
        tabStatus: () => ({ flagged: true, reason: REASON, url: PAGE }),
        withdrawReport: () => ({ ok: false, reason: "nope" })
      }
    });
    await p.els["report-btn"].click();
    await p.settle();
    expect(p.answer().kind === "flagged" && p.els["report-done"].textContent === T("popup_failed"),
      "a refused withdrawal leaves the red answer up and says it did not work",
      "a refused withdrawal: answer " + p.answer().kind + ", outcome " + p.els["report-done"].textContent);
    expect(p.focused() === p.els["report-btn"],
      "...with focus back on the button to try again",
      "focus after a failure is on " + (p.focused() && p.focused().id));
  }
  {
    let state = "soft";
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state, scope: "site", host: H }),
        tabStatus: () => ({ flagged: true, reason: REASON, url: PAGE }),
        silenceSite: () => { state = "quiet"; return { ok: true }; }
      }
    });
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await p.settle();
    const msg = p.sent.find((m) => m.type === "silenceSite");
    expect(msg && msg.hostname === H && msg.url === PAGE && msg.tabId === 7,
      "silenceSite carries hostname, url and tabId",
      "silenceSite was sent as " + JSON.stringify(msg));
    expect(p.answer().kind === "", "...and the red answer goes once the site is silenced",
      "after silencing, the popup still shows " + p.answer().kind);
    expect(p.focused() === p.els["report-done"],
      "...and focus moves to the outcome, not the undo button",
      "focus after silencing is on " + (p.focused() && p.focused().id));
  }
  {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "soft", scope: "site", host: H }),
        silenceSite: () => ({ ok: false, reason: "trusted-root" })
      }
    });
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await p.settle();
    expect(p.focused() === p.els["silence-no"],
      "a refused silence puts focus back on the safe answer",
      "focus after a refused silence is on " + (p.focused() && p.focused().id));
  }
  {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state: "quiet", scope: "site", host: H }),
        clearDismissals: () => ({ ok: true })
      }
    });
    await p.els["report-btn"].click();
    await p.settle();
    const msg = p.sent.find((m) => m.type === "clearDismissals");
    expect(msg && msg.hostname === H && msg.url === PAGE,
      "clearDismissals carries hostname and url",
      "clearDismissals was sent as " + JSON.stringify(msg));
    expect(p.focused() === p.els["report-done"], "...and focus moves to the outcome",
      "focus after clearing is on " + (p.focused() && p.focused().id));
  }
  {
    const p = await openPopup({ url: PAGE, worker: { siteState: () => ({ state: "soft", scope: "site", host: H }) } });
    await p.els["silence-btn"].click();
    expect(p.focused() === p.els["silence-no"], "the confirmation starts on 'No'",
      "the confirmation starts on " + (p.focused() && p.focused().id));
    await p.els["silence-no"].click();
    expect(p.focused() === p.els["silence-btn"],
      "'No' puts focus back on 'Stop the reminders'",
      "focus after 'No' is on " + (p.focused() && p.focused().id));
  }

  // --- 11. pages that cannot be reported on their own (C4, U10) -------------
  console.log("pages with no page of their own");
  const GMAIL = "https://mail.google.com/mail/u/0/#inbox/FMfcgzScamMessage";
  for (const [name, url, hidden] of [
    ["a Gmail message", GMAIL, true],
    ["the Gmail inbox", "https://mail.google.com/mail/u/0/#inbox", true],
    ["a trusted homepage", "https://www.google.com/", true],
    ["a shared host's homepage (pastebin)", "https://pastebin.com/", true],
    ["a shared host's homepage (bit.ly)", "https://bit.ly/", true],
    ["a page on a shared host", "https://pastebin.com/AbCd1234", false],
    ["a page on a trusted host", FORM, false],
    ["a search on a trusted host", "https://www.google.com/search?q=x", false],
    ["an ordinary site's homepage (a site-wide report)", "https://shop-example.test/", false]
  ]) {
    const p = await openPopup({ url });
    expect(p.els["report-btn"].hidden === hidden,
      name + (hidden ? ": no report button" : ": the report button is offered"),
      name + ": the report button is " + (p.els["report-btn"].hidden ? "hidden" : "shown"));
  }
  {
    const p = await openPopup({ url: GMAIL });
    expect(!p.els["quiet-note"].hidden &&
           p.els["quiet-note"].textContent === T("popup_report_gmail"),
      "Gmail points to its own 'Report phishing' instead",
      "the Gmail hint is missing: " + JSON.stringify(p.els["quiet-note"].textContent));
    // A press that lands before the state arrives still sends nothing.
    await p.els["report-btn"].click();
    await p.settle();
    expect(!p.sent.some((m) => m.type === "reportScam") &&
           !find(p.els["report-done"], (e) => e.tag === "a"),
      "a press on Gmail reports nothing and builds no Safe Browsing link",
      "a press on Gmail sent " + p.sent.map((m) => m.type).join(", "));
  }
  {
    const p = await openPopup({ url: "https://www.google.com/" });
    expect(p.els["quiet-note"].hidden, "no Gmail hint outside Gmail",
      "the Gmail hint shows on google.com");
  }
  {
    // Soft state on a page with no page key cannot be silenced (the worker
    // refuses it), so the control is not offered.
    const p = await openPopup({
      url: "https://docs.google.com/",
      worker: { siteState: () => ({ state: "soft", scope: "site", host: "docs.google.com" }) }
    });
    expect(p.els["silence-btn"].hidden, "no silence control where nothing can be silenced",
      "the silence control is offered on a trusted homepage");
  }

  // --- 12. the Google preview keeps the port (U12) --------------------------
  console.log("report preview");
  {
    const PORTED = "https://login-verify.test:8443/secure/verify?x=1";
    const p = await openPopup({ url: PORTED, worker: { reportScam: () => ({ ok: true, scope: "site" }) } });
    await p.els["report-btn"].click();
    await p.settle();
    const link = find(p.els["report-done"], (e) => e.tag === "a");
    const sentUrl = link ? decodeURIComponent(link.href.split("?url=")[1] || "") : "";
    expect(sentUrl === "https://login-verify.test:8443/secure/verify" &&
           p.els["report-done"].textContent.includes(
             T("popup_report_google_sends", { url: "login-verify.test:8443/secure/verify" })),
      "the preview shows the port that the link actually sends",
      "link " + sentUrl + " / preview " + p.els["report-done"].textContent);
    expect(p.focused() === p.els["report-done"],
      "after reporting, focus is on the thank-you (not the Google link)",
      "focus after reporting is on " + (p.focused() && (p.focused().id || p.focused().tag)));
  }

  // --- 13. the outcome line is announced (U13) ------------------------------
  console.log("accessibility");
  {
    const tag = (html.match(/<div id="report-done"[^>]*>/) || [""])[0];
    expect(/\brole="status"/.test(tag) && /\baria-live="polite"/.test(tag) &&
           /\btabindex="-1"/.test(tag),
      "#report-done is a polite status region that can take focus",
      "#report-done is " + tag);
  }

  // --- one page, said as one page ------------------------------------------
  // On a shared or trusted site the worker keeps every decision to the one page
  // in front of the person. The popup used to describe it as the whole site:
  // "Guardian will not warn you on pastebin.com", when every other paste on
  // pastebin.com is still checked.
  console.log("one-page wording");
  {
    const PASTE = "https://pastebin.com/raw/AbCd1234", PH = "pastebin.com";
    for (const [state, key] of [["soft", "popup_soft_here_page"], ["quiet", "popup_quiet_here_page"]]) {
      const p = await openPopup({ url: PASTE, worker: { siteState: () => ({ state, scope: "page", host: PH }) } });
      expect(p.els["quiet-note"].textContent === T(key, { host: PH }),
        state + " on one page of a shared site says 'this page of'",
        state + " on one page says: " + p.els["quiet-note"].textContent);
    }
    let state = "soft";
    const p = await openPopup({
      url: PASTE,
      worker: {
        siteState: () => ({ state, scope: "page", host: PH }),
        silenceSite: () => { state = "quiet"; return { ok: true, scope: "page" }; }
      }
    });
    await p.els["silence-btn"].click();
    expect(p.els["silence-confirm-text"].textContent === T("popup_silence_confirm_page", { host: PH }),
      "the confirmation asks about this page, not the whole site",
      "the confirmation says: " + p.els["silence-confirm-text"].textContent);
    await p.els["silence-yes"].click();
    await p.settle();
    expect(p.els["report-done"].textContent === T("popup_silence_done_page", { host: PH }),
      "...and the result names this page", "after silencing: " + p.els["report-done"].textContent);
    for (const [st, handler, key] of [
      ["quiet", "clearDismissals", "popup_quiet_undone_page"],
      ["reported", "withdrawReport", "popup_undo_done_page"]
    ]) {
      const q = await openPopup({
        url: PASTE,
        worker: { siteState: () => ({ state: st, scope: "page", host: PH }), [handler]: () => ({ ok: true }) }
      });
      await q.els["report-btn"].click();
      await q.settle();
      expect(q.els["report-done"].textContent === T(key, { host: PH }),
        handler + " on one page says it was this page",
        handler + " on one page says: " + q.els["report-done"].textContent);
    }
  }

  // --- Report pressed before the site state arrives ---------------------------
  // While the worker wakes, the button is briefly on screen even where nothing
  // can be reported. Pressing it used to hide it with no word and drop the focus
  // to nothing; on Gmail the hint then appeared twice.
  console.log("a press before the site state arrives");
  for (const [url, name, key] of [
    ["https://www.google.com/", "a trusted homepage", "popup_report_homepage"],
    ["https://pastebin.com/", "a shared homepage", "popup_report_homepage"],
    ["https://mail.google.com/mail/u/0/#inbox/FMfcgScam", "Gmail", "popup_report_gmail"]
  ]) {
    let release;
    const held = new Promise((r) => { release = r; });
    const host = new URL(url).hostname;
    const p = await openPopup({ url, worker: { siteState: () => held } });
    await p.els["report-btn"].click();
    await p.settle();
    const want = T(key, { host });
    expect(!p.els["report-done"].hidden && p.els["report-done"].textContent === want &&
           p.focused() === p.els["report-done"] && !p.sent.some((m) => m.type === "reportScam"),
      name + ": says what happened, takes the focus, and reports nothing",
      name + ": shown \"" + p.els["report-done"].textContent + "\", focus on " + (p.focused() && p.focused().id));
    release({ state: "none", scope: "page", host });
    await p.settle();
    const shown = [p.els["quiet-note"], p.els["report-done"]].filter((e) => !e.hidden && e.textContent === want).length;
    expect(shown === 1, name + ": the message is shown once", name + ": the message is shown " + shown + " times");
  }

  // --- the rest of the one-page wording ------------------------------------
  // The note said "this page of pastebin.com" while the button beside it said
  // "Warn me on this website again" and the answer said "you said this website
  // is fine".
  console.log("one-page wording, buttons and answer");
  {
    const PASTE = "https://pastebin.com/raw/AbCd1234", PH = "pastebin.com";
    const p = await openPopup({
      url: PASTE, facts: facts("Hello"), analyze: { score: 9, isScam: true },
      worker: { siteState: () => ({ state: "soft", scope: "page", host: PH }) }
    });
    expect(p.els["report-btn"].textContent === T("popup_quiet_undo_page") &&
           p.els["silence-btn"].textContent === T("popup_silence_page"),
      "the undo button and the silence link say 'this page'",
      "button \"" + p.els["report-btn"].textContent + "\", link \"" + p.els["silence-btn"].textContent + "\"");
    const a = await p.press();
    expect(a.kind === "quiet_page", "the 'you said this is fine' answer says 'this page'",
      "the quiet answer on one page was " + a.kind);
    const q = await openPopup({
      url: PAGE, facts: facts("Hello"), analyze: { score: 9, isScam: true },
      worker: { siteState: () => ({ state: "soft", scope: "site", host: "shop-example.test" }) }
    });
    expect((await q.press()).kind === "quiet" && q.els["silence-btn"].textContent === T("popup_silence"),
      "an ordinary site keeps the 'this website' wording", "an ordinary site lost its wording");
  }

  // --- a state answer overtaken by the person's own action -----------------
  // Report pressed while the site-state answer was still on its way: that
  // answer described the site BEFORE the report, and rendering it brought back
  // "Stop the reminders" on a site the person had just reported.
  console.log("a site-state answer overtaken by an action");
  {
    let release, asked = 0, reported = false;
    const held = new Promise((r) => { release = r; });
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => { asked++; return asked === 1 ? held : { state: reported ? "reported" : "soft", scope: "site", host: "shop-example.test" }; },
        reportScam: () => { reported = true; return { ok: true, scope: "site" }; }
      }
    });
    await p.els["report-btn"].click();
    await p.settle();
    release({ state: "soft", scope: "site", host: "shop-example.test" }); // the stale answer
    await p.settle();
    expect(p.els["silence-btn"].hidden && p.els["silence-confirm"].hidden && asked >= 2,
      "a stale answer is read again, and no silence offer comes back after reporting",
      "after reporting: silence offer " + (p.els["silence-btn"].hidden ? "hidden" : "SHOWN") + ", state asked " + asked + " times");
  }

  // --- a page that is never softened ----------------------------------------
  // The tab still shows the full warning on a site the person softened: that
  // only happens on a page asking for a password. Offering to silence it would
  // change nothing, and "Done. Guardian will not warn you" would be untrue.
  console.log("a page that is never softened");
  for (const state of ["soft", "quiet"]) {
    const p = await openPopup({
      url: PAGE,
      worker: {
        siteState: () => ({ state, scope: "site", host: "shop-example.test" }),
        tabStatus: () => ({ flagged: true, reason: "r", url: PAGE })
      }
    });
    expect(p.els["silence-btn"].hidden && !p.els["quiet-note"].hidden &&
           p.els["quiet-note"].textContent === T("popup_conclusive_here") &&
           p.els["report-btn"].textContent === T("popup_quiet_undo"),
      state + " site still showing the full warning: says why, offers no silencing, keeps the undo",
      state + ": note \"" + p.els["quiet-note"].textContent + "\", silence " + (p.els["silence-btn"].hidden ? "hidden" : "shown"));
  }

  // --- a trailing dot is the same host -------------------------------------
  console.log("a trailing dot");
  {
    const p = await openPopup({ url: "https://mail.google.com./mail/u/0/#inbox/FMfcgScam" });
    expect(p.els["report-btn"].hidden && p.els["quiet-note"].textContent === T("popup_report_gmail"),
      "mail.google.com. is Gmail: no report button, Gmail's own button suggested",
      "a trailing-dot Gmail address offered Report");
  }

  console.log(fails === 0
    ? "PASS - the popup answers truthfully, and every control does what it says"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})().catch((e) => {
  console.log("FAIL: the test itself threw: " + (e && e.stack || e));
  process.exit(1);
});
