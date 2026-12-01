// Can a web page get rid of Guardian's warning without the person?
//
//   node test-pages/check-page-trust.js
//
// An outside security review found four ways it could, all with zero real
// clicks:
//   - the page's own script "clicked" Guardian's buttons for the person
//     (element.click() and dispatched events reach a listener just like a
//     real click unless the listener checks event.isTrusted);
//   - the page planted its own element called .guardian-banner, and Guardian
//     looked for that class, decided its warning was already up, and drew
//     nothing;
//   - the page simply deleted the warning, and nothing noticed;
//   - the softened reminder's "Stop reminding me" button, pressed by the page,
//     silenced Guardian on that site for good.
// It also covers the other half of the same review: a trusted site (Google
// Docs, say) is never scored, but a page on it that the person reported is
// still warned about.
//
// And the second review's page-side findings:
//   - a dismissal on a shared host (storage.googleapis.com) quieted
//     feed-listed phishing in every other bucket on it;
//   - the worker's "is the warned page still here?" question, which keeps the
//     red toolbar mark from being cleared by a sub-frame load;
//   - a silent cross-site sub-frame told the popup the page was a scam;
//   - dismissing a warning relayed from a sub-frame recorded the TOP site as
//     fine;
//   - an email carrying its own .guardian-banner stopped Gmail's warning.
//
// Everything runs the REAL content scripts, in manifest order, inside a stub
// DOM that keeps parent links, so removal, isConnected and event propagation
// (window capture first, then the button) behave the way they do in Chrome.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
process.chdir(ROOT);
const man = JSON.parse(fs.readFileSync("manifest.json", "utf8"));

let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);
const check = (cond, good, fail) => (cond ? ok(good) : bad(fail));

const SCAM_TEXT =
  "Your computer is infected with a virus. Windows Defender detected malware. " +
  "Call Microsoft support now on 1-800-555-0142 immediately. " +
  "Do not turn off your computer.";

// "a, button" and other tag selectors find nothing on this page; selectors
// made only of class names are matched for real.
function classesOf(sel) {
  const parts = String(sel).split(",").map((s) => s.trim());
  if (!parts.every((p) => /^\.[\w-]+$/.test(p))) return null;
  return parts.map((p) => p.slice(1));
}

function world(opts) {
  opts = opts || {};
  const hostname = opts.hostname || "scam-example.top";
  const href = opts.href || "https://" + hostname + "/forms/d/e/1FAIpQ/viewform";
  const sent = []; // every message a content script sent to the worker
  const held = []; // checkUrl replies held back by opts.holdCheckUrl until release()
  const onMessage = []; // chrome.runtime.onMessage listeners
  const winListeners = []; // window.addEventListener, with capture flag
  const observers = []; // every MutationObserver created
  const observed = []; // what each observe() call watched
  let root = null;

  function notify() {
    // Like the real thing: delivered later, as a microtask, never inline.
    queueMicrotask(() => {
      for (const o of observers) if (o.target) o.cb([], o);
    });
  }

  function makeEl(tag) {
    const e = {
      tagName: String(tag).toUpperCase(), parentNode: null, children: [],
      attrs: {}, style: {}, _class: "", _text: "", _listeners: [], id: "",
      classList: {
        add(...cs) { for (const c of cs) if (!e.classList.contains(c)) e._class = (e._class + " " + c).trim(); },
        remove(c) { e._class = e._class.split(/\s+/).filter((x) => x && x !== c).join(" "); },
        contains(c) { return e._class.split(/\s+/).includes(c); }
      },
      get className() { return e._class; },
      set className(v) { e._class = String(v); },
      get textContent() { return e._text + e.children.map((c) => c.textContent).join(""); },
      set textContent(v) { e._text = String(v); e.children = []; },
      get innerText() { return e.textContent; },
      get parentElement() { return e.parentNode; },
      nodeType: 1,
      set innerText(v) { e.textContent = v; },
      get isConnected() {
        let n = e;
        while (n.parentNode) n = n.parentNode;
        return n === root;
      },
      _detach(c) {
        const i = e.children.indexOf(c);
        if (i >= 0) e.children.splice(i, 1);
        c.parentNode = null;
      },
      appendChild(c) {
        if (c.parentNode) c.parentNode._detach(c);
        c.parentNode = e;
        e.children.push(c);
        notify();
        return c;
      },
      insertBefore(c) { return e.appendChild(c); },
      remove() {
        if (!e.parentNode) return;
        e.parentNode._detach(e);
        notify();
      },
      contains(n) {
        for (; n; n = n.parentNode) if (n === e) return true;
        return false;
      },
      closest(sel) {
        const cls = classesOf(sel);
        if (!cls) return null;
        for (let n = e; n; n = n.parentNode) {
          if (n.classList && cls.some((c) => n.classList.contains(c))) return n;
        }
        return null;
      },
      querySelectorAll(sel) {
        const cls = classesOf(sel);
        const out = [];
        if (!cls) return out;
        const walk = (n) => {
          for (const c of n.children) {
            if (cls.some((k) => c.classList.contains(k))) out.push(c);
            walk(c);
          }
        };
        walk(e);
        return out;
      },
      querySelector(sel) { return e.querySelectorAll(sel)[0] || null; },
      matches() { return false; },
      addEventListener(type, fn, cap) { e._listeners.push({ type, fn, capture: !!cap }); },
      removeEventListener(type, fn) {
        e._listeners = e._listeners.filter((l) => !(l.type === type && l.fn === fn));
      },
      setAttribute(k, v) { e.attrs[k] = String(v); },
      getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
      removeAttribute(k) { delete e.attrs[k]; },
      focus() {},
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
    };
    return e;
  }

  root = makeEl("html");
  const head = makeEl("head");
  const body = makeEl("body");
  root.appendChild(head);
  root.appendChild(body);
  body._text = opts.text === undefined ? SCAM_TEXT : opts.text;

  // Gmail: an opened message is a div.a3s holding the email's own HTML.
  let mailBody = null;
  if (opts.gmail) {
    const thread = makeEl("div");
    mailBody = makeEl("div");
    mailBody.className = "a3s";
    mailBody._text = opts.mail || "";
    if (opts.mailDecoy) {
      // Part of the EMAIL: the sender wrote this element into the message.
      const fake = makeEl("div");
      fake.className = "guardian-banner";
      mailBody.appendChild(fake);
    }
    thread.appendChild(mailBody);
    body.appendChild(thread);
  }

  if (opts.plant) {
    // What a hostile page does BEFORE Guardian runs: an empty, invisible
    // element wearing the warning's class name.
    const fake = makeEl("div");
    fake.className = "guardian-banner";
    body.appendChild(fake);
  }

  const doc = {
    documentElement: root, head, body, title: "Virus detected",
    fullscreenElement: null, activeElement: null,
    createElement: makeEl,
    querySelector: (sel) => root.querySelector(sel),
    querySelectorAll: (sel) => {
      // The one non-class selector the Gmail scanner sweeps with.
      const m = /^div\.a3s:not\(\[([\w-]+)\]\)$/.exec(String(sel));
      if (m) return root.querySelectorAll(".a3s").filter((el) => !(m[1] in el.attrs));
      return root.querySelectorAll(sel);
    },
    addEventListener() {}
  };

  function MO(cb) { this.cb = cb; this.target = null; observers.push(this); }
  MO.prototype.observe = function (t, o) { this.target = t; observed.push({ target: t, opts: o }); };
  MO.prototype.disconnect = function () { this.target = null; };

  let tid = 0;
  const ctx = {
    console, URL, navigator: { language: "en" }, document: doc,
    location: {
      protocol: "https:", hostname, href, origin: "https://" + hostname, hash: "",
      // A sub-frame knows the origins of the pages it sits in; a top frame
      // has none.
      ancestorOrigins: opts.ancestors || [],
      replace() {}
    },
    sessionStorage: { getItem: () => null, setItem() {} },
    // Timers are recorded and never run: nothing here depends on the 1.2 s
    // rescan or the 700 ms close fallback, and running them would only add
    // noise.
    setTimeout: () => ++tid, clearTimeout() {}, setInterval: () => ++tid, clearInterval() {},
    requestAnimationFrame: (fn) => setImmediate(fn),
    getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    ResizeObserver: function () { this.observe = () => {}; },
    MutationObserver: MO,
    chrome: {
      runtime: {
        id: "x", lastError: null,
        sendMessage(m, cb) {
          sent.push(m);
          const reply = m && m.type === "checkUrl" ? (opts.checkUrl || { blocked: false }) : undefined;
          if (cb && m && m.type === "checkUrl" && opts.holdCheckUrl) held.push(() => cb(reply));
          else if (cb) setImmediate(() => cb(reply));
          return Promise.resolve(reply);
        },
        onMessage: { addListener(fn) { onMessage.push(fn); } },
        getURL: (p) => "chrome-extension://x/" + p
      },
      storage: { local: { get: async () => opts.stored || {}, set: async () => {} } }
    }
  };
  ctx.window = ctx;
  // A sub-frame's window.top is some other window.
  ctx.top = opts.sub ? {} : ctx;
  ctx.self = ctx;
  ctx.addEventListener = (type, fn, cap) => winListeners.push({ type, fn, capture: !!cap });
  ctx.removeEventListener = (type, fn, cap) => {
    const i = winListeners.findIndex((l) => l.type === type && l.fn === fn && l.capture === !!cap);
    if (i >= 0) winListeners.splice(i, 1);
  };
  vm.createContext(ctx);

  const bundle = man.content_scripts.find((c) =>
    c.js.includes(opts.gmail ? "content/gmail-scan.js" : "content/page-scan.js")).js;
  for (const f of bundle) {
    vm.runInContext(fs.readFileSync(f, "utf8"), ctx, { filename: f });
  }

  // A click as the browser delivers it: window capture listeners first (where
  // Guardian's banner handler sits), then the button's own listeners, then
  // bubbling. stopImmediatePropagation ends it, as in Chrome.
  function click(target, isTrusted) {
    const ev = {
      type: "click", target, isTrusted, defaultPrevented: false, _stop: false, _imm: false,
      preventDefault() { this.defaultPrevented = true; },
      stopPropagation() { this._stop = true; },
      stopImmediatePropagation() { this._stop = true; this._imm = true; }
    };
    const run = (list, capture) => {
      for (const l of list.slice()) {
        if (l.type !== "click" || l.capture !== capture) continue;
        l.fn(ev);
        if (ev._imm) return true;
      }
      return ev._stop;
    };
    if (run(winListeners, true)) return ev;
    for (const l of target._listeners.slice()) {
      if (l.type !== "click") continue;
      l.fn(ev);
      if (ev._imm) return ev;
    }
    if (ev._stop) return ev;
    for (let n = target.parentNode; n; n = n.parentNode) if (run(n._listeners, false)) return ev;
    run(winListeners, false);
    return ev;
  }

  // Straight at the button's own listener, skipping the window handler: the
  // button must refuse a made-up click on its own too, not only because the
  // window handler happens to stop it first.
  function fireAt(target, isTrusted) {
    const ev = {
      type: "click", target, isTrusted,
      preventDefault() {}, stopPropagation() {}, stopImmediatePropagation() {}
    };
    for (const l of target._listeners.slice()) if (l.type === "click") l.fn(ev);
  }

  // Guardian's own full-page warnings: built by guardianBuildBanner, which
  // gives them a dialog role. The planted decoy has none.
  const banners = () =>
    root.querySelectorAll(".guardian-banner").filter((b) => b.attrs.role === "dialog");

  const release = () => { while (held.length) held.shift()(); };
  return { ctx, sent, onMessage, winListeners, observed, root, body, mailBody, makeEl, click, fireAt, banners, release };
}

// The content script awaits a storage read, and the worker's replies and the
// observers arrive later still. Let all of it settle.
async function settle() {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}
const types = (w) => w.sent.map((m) => m && m.type);

(async () => {
  // --- 1. a planted decoy does not suppress the warning ---------------------
  {
    const w = world({ plant: true });
    await settle();
    const b = w.banners();
    check(b.length === 1 && b[0].isConnected,
      "a page that planted its own .guardian-banner still gets Guardian's warning",
      "a planted .guardian-banner stopped the warning being drawn (" + b.length + ")");
  }

  // --- 2. made-up clicks do nothing; real ones work -------------------------
  {
    const w = world();
    await settle();
    const banner = w.banners()[0];
    if (!banner) {
      bad("control: the scam page was not warned about, so nothing below means anything");
    } else {
      ok("control: the scam page is warned about");
      const dismiss = banner.querySelector(".guardian-btn-secondary");
      const close = banner.querySelector(".guardian-btn-primary");
      const before = w.sent.length;

      const e1 = w.click(dismiss, false);
      const e2 = w.click(close, false);
      w.fireAt(dismiss, false);
      w.fireAt(close, false);
      await settle();
      const after = types(w).slice(before);
      check(banner.isConnected,
        "a made-up click on \"This is not a scam\" leaves the warning up",
        "the page's own script dismissed the warning");
      check(!after.includes("reportMistake"),
        "a made-up click records no dismissal",
        "a made-up click recorded a dismissal, softening every later visit");
      check(!after.includes("closeTab"),
        "a made-up click on \"Close this page\" does nothing",
        "a made-up click ran the close button");
      check(e1._imm && e1.defaultPrevented && e2._imm && e2.defaultPrevented,
        "made-up clicks aimed at Guardian's buttons are swallowed, not passed on",
        "a made-up click on a Guardian button was let through to the page");

      // And a real one, which is what a keyboard press on the button also is.
      w.click(dismiss, true);
      await settle();
      const rm = w.sent.filter((m) => m && m.type === "reportMistake");
      check(!banner.isConnected && rm.length === 1 && !("remember" in rm[0]),
        "a real click closes the warning and only logs it (nothing to remember)",
        "a real click on dismiss did not work (" + JSON.stringify(rm) + ")");
      check(rm.every((m) => !m.strong),
        "the dismissal never asks for the strong, permanent silence",
        "the dismissal still sends strong:true");
      check(w.banners().length === 0,
        "a warning the PERSON dismissed is not put back",
        "Guardian put back a warning the person had dismissed");
    }
  }
  {
    const w = world();
    await settle();
    const banner = w.banners()[0];
    if (banner) {
      w.click(banner.querySelector(".guardian-btn-primary"), true);
      check(types(w).includes("closeTab"),
        "a real click on \"Close this page\" closes it",
        "a real click on \"Close this page\" did nothing");
    } else {
      bad("no warning for the close-button case");
    }
  }

  // --- 3. a deleted warning comes back, up to the cap ------------------------
  {
    const w = world();
    await settle();
    let restored = 0;
    for (let i = 0; i < 12; i++) {
      const cur = w.banners()[0];
      if (!cur) break;
      cur.remove(); // the page throws the warning away
      await settle();
      if (w.banners().length === 1) restored++;
    }
    check(restored === 10,
      "a warning the page deletes is put back, at most 10 times per page",
      "the warning was put back " + restored + " times, want exactly 10");
    const clickHandlers = w.winListeners.filter((l) => l.type === "click" && l.capture).length;
    check(clickHandlers <= 1,
      "a thrown-away warning does not leave its click handler behind",
      clickHandlers + " window click handlers left after the put-backs");
  }

  // --- 4. the softened reminder sends nothing lasting -----------------------
  {
    const w = world({ stored: { guardianDismissals: { "scam-example.top": 1 } } });
    await settle();
    const strip = w.root.querySelector(".guardian-caution-softened");
    check(w.banners().length === 0 && strip && strip.isConnected,
      "after one dismissal the page gets the calm reminder, not the takeover",
      "the dismissal ladder did not soften the warning");
    if (strip) {
      const btns = strip.querySelectorAll(".guardian-caution-dismiss");
      const label = btns[0] ? btns[0].textContent : "";
      check(btns.length === 1 && label === w.ctx.guardianT("caution_dismiss"),
        "the reminder has one button, \"" + label + "\"",
        "the reminder's button is \"" + label + "\" (" + btns.length + " buttons)");
      const before = w.sent.length;
      w.click(btns[0], false);
      check(strip.isConnected, "a made-up click leaves the reminder up",
        "the page's own script closed the reminder");
      w.click(btns[0], true);
      await settle();
      const after = w.sent.slice(before);
      check(!strip.isConnected, "a real click closes the reminder",
        "a real click did not close the reminder");
      check(!after.some((m) => m && (m.type === "reportMistake" || m.strong)),
        "closing the reminder sends nothing: going quiet lives in the popup",
        "closing the reminder still told the worker something: " + JSON.stringify(after));
    }
  }

  // --- 5. the advert cover's undo and the plain strip -----------------------
  {
    const w = world({ text: "" });
    await settle();
    let undone = 0;
    const cover = w.ctx.guardianBuildAdCover("evil.example", "decoy", () => undone++);
    const undo = cover.querySelector(".guardian-adcover-undo");
    w.fireAt(undo, false);
    check(undone === 0, "a made-up click cannot switch the advert shield off",
      "a made-up click pressed the advert cover's undo");
    w.fireAt(undo, true);
    check(undone === 1, "a real click on the undo still works",
      "a real click on the advert cover's undo did nothing");
    // The review: say what undo does. It puts the button back, and it also
    // stops Guardian covering buttons on the whole site, which the person
    // should be able to read before pressing it.
    const titled = w.ctx.guardianBuildAdCover("evil.example", "decoy", () => {}, "downloads.example")
      .querySelector(".guardian-adcover-undo");
    check(/put it back/.test(titled.textContent) && titled.title.includes("downloads.example") &&
        /stops covering buttons/.test(titled.title),
      "the undo says it puts the button back, and that it stops covering buttons on this site",
      "the undo reads " + JSON.stringify(titled.textContent) + " / " + JSON.stringify(titled.title));

    let closed = 0;
    const bar = w.ctx.guardianBuildCaution("caution_text", "", () => closed++);
    w.root.appendChild(bar);
    w.fireAt(bar.querySelector(".guardian-caution-dismiss"), false);
    check(closed === 0 && bar.isConnected, "a made-up click cannot close a caution strip",
      "a made-up click closed a caution strip");
    w.fireAt(bar.querySelector(".guardian-caution-dismiss"), true);
    check(closed === 1 && !bar.isConnected, "a real click closes a caution strip",
      "a real click did not close a caution strip");
  }

  // --- 6. trusted sites: never scored, but a listed page is still warned ----
  {
    const w = world({ hostname: "docs.google.com" });
    await settle();
    const t = types(w);
    check(w.banners().length === 0 && !w.root.querySelector(".guardian-caution"),
      "scam wording on a trusted site draws nothing",
      "a trusted site was warned about on its words alone");
    check(t.every((x) => x === "checkUrl") && t.includes("checkUrl"),
      "a trusted page only asks the worker about its own address",
      "a trusted page did more than the address check: " + t.join(", "));
    check(!w.observed.some((o) => o.target === w.body),
      "no rescanning observer runs on a trusted site",
      "the rescanning observer was started on a trusted site");

    let answered = 0;
    let keptOpen = false;
    for (const fn of w.onMessage) {
      const r = fn({ type: "guardianCollect" }, {}, () => answered++);
      if (r === true) keptOpen = true;
    }
    check(answered === 0 && !keptOpen,
      "on a trusted site with nothing flagged, the popup question is left to others",
      "page-scan answered the popup on a trusted site it did not flag");
  }
  for (const [source, key] of [["you", "reason_reported_self"], ["feed", "reason_reported_site"]]) {
    const w = world({ hostname: "docs.google.com", checkUrl: { blocked: true, source } });
    await settle();
    const b = w.banners()[0];
    const text = b ? b.querySelector(".guardian-banner-text").textContent : "";
    check(b && text === w.ctx.guardianT(key),
      "a trusted page listed by " + (source === "you" ? "the person" : "a feed") + " is warned about, with the right reason",
      "a listed trusted page (" + source + ") got " + (b ? "\"" + text + "\"" : "no warning"));
    check(types(w).includes("scamDetected") && !types(w).includes("aiCheck"),
      "it is counted, and still nothing reads its words",
      "a listed trusted page was not reported, or was scored: " + types(w).join(", "));
    let reply = null;
    for (const fn of w.onMessage) fn({ type: "guardianCollect" }, {}, (r) => { reply = r; });
    check(reply && reply.isScam === true,
      "once flagged, a trusted page tells the popup so",
      "a flagged trusted page did not answer the popup");
  }

  // --- 7. the way out stays on screen when zoomed --------------------------
  {
    const css = fs.readFileSync("banner/banner.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    const rules = [];
    for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      rules.push({ sel: m[1].trim(), body: m[2] });
    }
    const sticky = rules.filter((r) => /position:\s*sticky/.test(r.body));
    check(sticky.length >= 1 && sticky.every((r) =>
        r.sel.includes(".guardian-banner-actions") &&
        r.sel.includes(":not(.guardian-inline)") &&
        /bottom:\s*0/.test(r.body) && /background:/.test(r.body)),
      "the full-page warning's buttons stick to the bottom, on the warning's colour",
      "no sticky, backed button bar scoped to the full-page warning: " +
        JSON.stringify(sticky.map((r) => r.sel)));
    check(rules.some((r) => r.sel.includes(".guardian-banner-actions") &&
        r.sel.includes("button") && /scroll-margin/.test(r.body)),
      "keyboard focus brings the buttons into view with room around them",
      "no scroll-margin on the warning's buttons");
    // Anything that names the email banner, other than to exclude it.
    const inline = rules.filter((r) => r.sel.replace(/:not\(\.guardian-inline\)/g, "").includes("guardian-inline"));
    check(inline.length > 0 && !inline.some((r) => /sticky/.test(r.body)) &&
        inline.some((r) => r.sel === ".guardian-inline .guardian-banner-actions" &&
                           /flex-direction:\s*row/.test(r.body)),
      "the email banner's layout is left alone",
      "the email banner's rules were changed");
  }

  // --- 8. dismissals on a shared host name one page, never the host ---------
  // storage.googleapis.com fronts thousands of unrelated buckets. The worker
  // keeps reports and feed entries there to one page; dismissals used to be
  // applied to the whole host, so one "This is not a scam" on bucket-a (honest,
  // or collected by scam #1) quieted feed-listed phishing in every other
  // bucket: no full warning, no scamDetected, so no red mark either.
  {
    const LOGIN = "https://storage.googleapis.com/other-bucket/login.html";
    const shared = (stored) => world({
      hostname: "storage.googleapis.com", href: LOGIN, text: "",
      checkUrl: { blocked: true, source: "feed" }, stored
    });
    for (const [what, stored] of [
      ["a whole-host dismissal", { guardianDismissals: { "storage.googleapis.com": 1 } }],
      ["a silenced whole host", { guardianDismissals: { "storage.googleapis.com": 2 } }],
      ["a dismissal of a parent domain", { guardianDismissals: { "googleapis.com": 1 } }],
      ["a dismissal of another bucket's page",
        { guardianDismissals: { "https://storage.googleapis.com/bucket-a/page.html": 1 } }],
      ["a 1.0 personal-allowlist entry for the host",
        { guardianUserAllowlist: ["storage.googleapis.com"] }]
    ]) {
      const w = shared(stored);
      await settle();
      check(w.banners().length === 1 && types(w).includes("scamDetected"),
        "on a shared host, " + what + " does not quiet a feed-listed page in another bucket",
        "on a shared host, " + what + " quieted a feed-listed page in another bucket (" +
          w.banners().length + " banners, sent " + types(w).join(",") + ")");
    }
    // The dismissal of THIS exact page still counts (a trailing slash and the
    // fragment aside): the ladder still works, page by page.
    {
      const w = world({
        hostname: "storage.googleapis.com", href: LOGIN + "/#top", text: "",
        checkUrl: { blocked: true, source: "feed" },
        stored: { guardianDismissals: { [LOGIN]: 1 } }
      });
      await settle();
      // A calm strip: the softened reminder, or the "might be a scam" strip
      // this free-hosting address had already raised before the feed answer.
      const strip = w.root.querySelector(".guardian-caution");
      check(w.banners().length === 0 && strip && !types(w).includes("scamDetected"),
        "on a shared host, a dismissal of this exact page still softens it",
        "a dismissal of this exact page on a shared host was ignored (" +
          w.banners().length + " banners, strip " + !!strip + ", sent " + types(w).join(",") + ")");
    }
    // A trusted host follows the same rule: an old whole-host dismissal of
    // docs.google.com does not soften a listed Google Form.
    {
      const w = world({
        hostname: "docs.google.com", checkUrl: { blocked: true, source: "feed" },
        stored: { guardianDismissals: { "docs.google.com": 1 } }
      });
      await settle();
      check(w.banners().length === 1,
        "on a trusted host, a whole-host dismissal does not soften a listed page",
        "a whole-host dismissal of docs.google.com softened a listed page");
    }
    // On an ordinary host, a page-shaped key means nothing: dismissals there
    // are by host, as before.
    {
      const w = world({
        stored: { guardianDismissals: { "https://scam-example.top/forms/d/e/1FAIpQ/viewform": 1 } }
      });
      await settle();
      check(w.banners().length === 1,
        "on an ordinary host, a page-shaped dismissal key is ignored",
        "a page-shaped key softened an ordinary host");
    }
  }

  // --- 9. the worker's "is the warned page still here?" ---------------------
  // Asked on every address change and finished load while the tab has a red
  // mark. The answer must come at once (no "return true"), from the top frame
  // only, in every branch, and only a PERSON's dismissal makes it "no".
  const stillHere = (w) => {
    let reply;
    let n = 0;
    let keptOpen = false;
    for (const fn of w.onMessage) {
      if (fn({ type: "guardianStillHere" }, {}, (r) => { n++; reply = r; }) === true) keptOpen = true;
    }
    return { reply, n, keptOpen };
  };
  {
    const w = world();
    await settle();
    let a = stillHere(w);
    check(a.n === 1 && !a.keptOpen && a.reply.flagged === true &&
        a.reply.href === w.ctx.location.href,
      "a warned page answers the worker at once: flagged, at its own address",
      "a warned page answered " + JSON.stringify(a));
    // The page throws the warning away more times than it is put back.
    for (let i = 0; i < 12; i++) {
      const cur = w.banners()[0];
      if (cur) cur.remove();
      await settle();
    }
    a = stillHere(w);
    check(w.banners().length === 0 && a.reply && a.reply.flagged === true,
      "a page deleting its warning does not make it answer \"no longer flagged\"",
      "a page that deleted its warning got the red mark cleared: " + JSON.stringify(a));
  }
  {
    // The review: closing the warning on the page leaves the toolbar mark.
    // The page can relabel that button or move it under the person's mouse;
    // a lasting "this is fine" is said in the popup, and the mark goes when
    // the person leaves the page.
    const w = world();
    await settle();
    w.click(w.banners()[0].querySelector(".guardian-btn-secondary"), true);
    await settle();
    const a = stillHere(w);
    check(a.n === 1 && a.reply.flagged === true && w.banners().length === 0,
      "after the PERSON closes the warning it still answers \"flagged\", so the toolbar mark stays",
      "a dismissed warning answered " + JSON.stringify(a));
  }

  // --- 9b. which button was pressed is decided by the element, not its class
  // A scam page swapped the class names on Guardian's two buttons, so a real
  // click on "Close this page" ran "This is not a scam"; or it planted its own
  // element with the dismiss class inside the warning (review audit).
  {
    const w = world();
    await settle();
    const banner = w.banners()[0];
    const close = banner && banner.querySelector(".guardian-btn-primary");
    const dismiss = banner && banner.querySelector(".guardian-btn-secondary");
    if (!close || !dismiss) {
      bad("setup: no warning with two buttons");
    } else {
      close.className = "guardian-btn-secondary";
      dismiss.className = "guardian-btn-primary";
      const before = w.sent.length;
      w.click(close, true);
      await settle();
      const after = w.sent.slice(before).map((m) => m && m.type);
      check(after.includes("closeTab") && !after.includes("reportMistake"),
        "with the class names swapped, a real click on Close still closes the page",
        "a class swap turned Close into a dismissal: " + JSON.stringify(after));
    }
  }
  {
    const w = world();
    await settle();
    const banner = w.banners()[0];
    if (!banner) {
      bad("setup: no warning");
    } else {
      const decoy = w.makeEl("div");
      decoy.className = "guardian-btn-secondary";
      banner.appendChild(decoy);
      const before = w.sent.length;
      w.click(decoy, true);
      await settle();
      const after = w.sent.slice(before).map((m) => m && m.type);
      check(banner.isConnected && !after.includes("reportMistake") && !after.includes("closeTab"),
        "a page's own element with the dismiss class, inside the warning, does nothing",
        "a planted dismiss-class element acted: " + JSON.stringify(after));
    }
  }
  for (const [what, opts, want] of [
    ["an ordinary page", { hostname: "news-example.test", text: "Tomatoes grow best in full sun." }, false],
    ["a trusted page", { hostname: "docs.google.com" }, false],
    ["a listed trusted page", { hostname: "docs.google.com", checkUrl: { blocked: true, source: "you" } }, true],
    ["a remote-control tool site", { hostname: "anydesk.com", text: "" }, false]
  ]) {
    const w = world(opts);
    await settle();
    const a = stillHere(w);
    check(a.n === 1 && !a.keptOpen && a.reply.flagged === want && a.reply.href === w.ctx.location.href,
      what + " answers the worker at once: flagged " + want,
      what + " answered " + JSON.stringify(a) + ", want flagged " + want);
  }
  {
    // The worker addresses this question to one frame and document. A fake
    // sign-in frame that raised the warning answers for itself, so the mark
    // is not lost when the page around it cannot show the relayed warning.
    const w = world({ hostname: "evil-login.top", sub: true, ancestors: ["https://news-example.test"] });
    await settle();
    const a = stillHere(w);
    check(a.n === 1 && !a.keptOpen && a.reply.href === w.ctx.location.href,
      "a sub-frame answers for its own document when asked",
      "a sub-frame's answer: " + JSON.stringify(a));
  }

  // --- 10. a frame that may not warn never tells the popup "scam" -----------
  // A cross-site widget frame with scareware wording and no login box draws
  // nothing (it is an advert's words, not the page's). Its popup answer used
  // to say isScam:true all the same, so the popup called the page a scam.
  {
    const collect = (w) => {
      let reply = null;
      for (const fn of w.onMessage) fn({ type: "guardianCollect" }, {}, (r) => { if (!reply) reply = r; });
      return reply;
    };
    const sub = world({ hostname: "widget-cdn.example", sub: true, ancestors: ["https://www.youtube.com"] });
    await settle();
    const r = collect(sub);
    check(sub.banners().length === 0 && !types(sub).includes("scamDetected"),
      "control: a scareware sub-frame with no login box draws nothing",
      "a scareware sub-frame warned on its own");
    check(r && r.isScam === false,
      "and it does not tell the popup the page is a scam",
      "a silent sub-frame told the popup \"scam\": " + JSON.stringify(r && { isScam: r.isScam, score: r.score }));
    const top = world();
    await settle();
    const rt = collect(top);
    check(rt && rt.isScam === true,
      "the same words in the top frame still answer \"scam\"",
      "the top frame stopped reporting a scam to the popup");
  }

  // --- 11. a warning relayed from a sub-frame is not "this site is fine" ----
  {
    const w = world({ hostname: "news-example.test", text: "Tomatoes grow best in full sun." });
    await settle();
    check(w.banners().length === 0, "control: an ordinary page is not warned about",
      "an ordinary page was warned about on its own");
    for (const fn of w.onMessage) fn({ type: "guardianShowOverlay", reason: "fake login" }, {}, () => {});
    await settle();
    const b = w.banners()[0];
    if (!b) {
      bad("a relayed warning was not drawn in the top frame");
    } else {
      const before = w.sent.length;
      w.click(b.querySelector(".guardian-btn-secondary"), true);
      await settle();
      const rm = w.sent.slice(before).filter((m) => m && m.type === "reportMistake");
      check(rm.length === 1 && !rm[0].remember && rm[0].hostname === "news-example.test" &&
          rm[0].source === "website",
        "dismissing a relayed warning only logs it, naming the top site",
        "dismissing a relayed warning sent " + JSON.stringify(rm));
    }
  }

  // --- 11b. this site's own finding takes over a relayed warning -----------
  // The worker's relay can arrive before this page's own feed lookup returns.
  // It used to swallow it: the banner kept the sub-frame's reason, this site's
  // own detection was never reported, and dismissing was not remembered for
  // this site even though the warning was now about it.
  {
    const w = world({
      hostname: "listed-site.test", text: "Tomatoes grow best in full sun.",
      checkUrl: { blocked: true, source: "feed" }, holdCheckUrl: true
    });
    await settle();
    for (const fn of w.onMessage) fn({ type: "guardianShowOverlay", reason: "fake login" }, {}, () => {});
    await settle();
    const own = () => w.sent.filter((m) => m && m.type === "scamDetected").length;
    check(w.banners().length === 1 && own() === 0, "the relayed warning is drawn first",
      "setup: expected one relayed banner and no report yet");
    w.release(); // now this page's own feed hit arrives
    await settle();
    const b = w.banners();
    check(b.length === 1, "still exactly one warning after this page's own finding",
      "found " + b.length + " warnings after the takeover");
    check(own() === 1, "this site's own detection is reported once it arrives",
      "this site's own feed hit was swallowed by the relay (" + own() + " reports)");
    if (b[0]) {
      const before = w.sent.length;
      w.click(b[0].querySelector(".guardian-btn-secondary"), true);
      await settle();
      const rm = w.sent.slice(before).filter((m) => m && m.type === "reportMistake");
      check(rm.length === 1 && !rm[0].remember && rm[0].hostname === "listed-site.test",
        "dismissing it is logged for this site, and remembers nothing",
        "dismissing the taken-over warning sent " + JSON.stringify(rm));
    }
  }

  // --- 12. an email cannot plant Gmail's warning ----------------------------
  {
    const MAIL =
      "Congratulations, you won an international sweepstakes. To claim your prize, " +
      "you must pay a processing fee before the winnings can be released.";
    for (const decoy of [false, true]) {
      const w = world({ gmail: true, hostname: "mail.google.com", href: "https://mail.google.com/mail/u/0/#inbox/x",
        text: "", mail: MAIL, mailDecoy: decoy });
      await settle();
      const mine = w.mailBody.parentNode.children.filter((c) =>
        c.classList.contains("guardian-banner") && c.attrs.role === "alert");
      check(mine.length === 1,
        decoy ? "an email carrying its own .guardian-banner still gets Guardian's warning"
              : "control: a scam email gets Guardian's inline warning",
        (decoy ? "a planted .guardian-banner in the email" : "a scam email") +
          " got " + mine.length + " Guardian warnings");
    }
  }

  // --- 12b. the person's own report is never softened from the popup --------
  // A page the person reported could rewrite its own address, so the popup no
  // longer recognised it as reported, and be offered "This page is not a
  // scam". Judged from the warning on screen instead.
  for (const [source, want, text] of [
    ["you", true, "Tomatoes grow best in full sun."],
    ["feed", false, "Tomatoes grow best in full sun."],
    // The page's own text flags it before the worker's answer arrives, so
    // the "you reported it" answer finds a warning already up.
    ["you", true, undefined]
  ]) {
    const w = world({ hostname: "listed-site.test", text, checkUrl: { blocked: true, source } });
    await settle();
    const det = w.sent.filter((m) => m && m.type === "scamDetected").pop() || {};
    let still = null, soft = null;
    for (const fn of w.onMessage) fn({ type: "guardianStillHere" }, {}, (r) => { still = still || r; });
    for (const fn of w.onMessage) fn({ type: "guardianSoftened" }, {}, (r) => { soft = soft || r; });
    await settle();
    // (When the page's own text flagged it first, that first detection went out
    // before the report's answer; the popup asks the page again, which is what
    // the live answer below is for.)
    check((text === undefined || det.conclusive === want) && still && still.conclusive === want &&
        soft && soft.softened === !want && (w.banners().length === 1) === want,
      (source === "you" ? "a page the person reported" : "a feed-listed page") +
        (text === undefined ? ", whose own text flagged it first," : "") +
        (want ? " is never softenable, and refuses to step down" : " is softenable, and steps down"),
      source + ": detected " + JSON.stringify(det.conclusive) + ", still " + JSON.stringify(still) +
        ", softened " + JSON.stringify(soft) + ", banners " + w.banners().length);
  }

  // --- 13. an email warning that goes missing comes back ---------------------
  // The "already flagged" mark on Gmail's element used to be checked first,
  // so a warning that was removed never came back, even when a fresh scan of
  // the same email found it was still a scam (review audit).
  {
    const MAIL = "Your Microsoft account has been suspended. Your computer is infected with a virus. " +
      "Call Microsoft support now on 1-800-555-0142 and buy gift cards to pay the technician.";
    const mineOf = (w) => w.mailBody.parentNode.children.filter((c) =>
      c.classList.contains("guardian-banner") && c.attrs.role === "alert");
    const w = world({ gmail: true, hostname: "mail.google.com", href: "https://mail.google.com/mail/u/0/#inbox/x",
      text: "", mail: MAIL });
    await settle();
    const first = mineOf(w)[0];
    if (!first) {
      bad("setup: the scam email was not warned about");
    } else {
      first.remove();
      await settle();
      const logged = w.sent.filter((m) => m && m.type === "scamDetected").length;
      check(mineOf(w).length === 1 && logged === 1,
        "a removed email warning is put back, and the email is not logged twice",
        "after removal: " + mineOf(w).length + " warnings, logged " + logged + " times");
      w.mailBody._text = MAIL + " Reply today.";
      w.mailBody.appendChild(w.makeEl("span")); // the email's contents change
      await settle();
      check(mineOf(w).length === 1,
        "...still exactly one warning after the email is re-read",
        "after a re-read: " + mineOf(w).length + " warnings");
      const cur = mineOf(w)[0];
      w.click(cur.querySelector(".guardian-btn-secondary"), true);
      await settle();
      w.mailBody.appendChild(w.makeEl("span"));
      await settle();
      check(mineOf(w).length === 0,
        "once the PERSON closes it, it stays closed",
        "a closed email warning came back: " + mineOf(w).length);
    }
  }

  console.log(fails === 0
    ? "PASS - a web page cannot dismiss, hide or silence Guardian's warning"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})().catch((e) => {
  console.log("  FAIL: threw: " + (e && e.stack));
  process.exit(1);
});
