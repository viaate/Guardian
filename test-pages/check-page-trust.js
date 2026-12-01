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
  const sent = []; // every message a content script sent to the worker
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
    querySelectorAll: (sel) => root.querySelectorAll(sel),
    addEventListener() {}
  };

  function MO(cb) { this.cb = cb; this.target = null; observers.push(this); }
  MO.prototype.observe = function (t, o) { this.target = t; observed.push({ target: t, opts: o }); };
  MO.prototype.disconnect = function () { this.target = null; };

  let tid = 0;
  const ctx = {
    console, URL, navigator: { language: "en" }, document: doc,
    location: {
      protocol: "https:", hostname,
      href: "https://" + hostname + "/forms/d/e/1FAIpQ/viewform", hash: "",
      replace() {}
    },
    sessionStorage: { getItem: () => null, setItem() {} },
    // Timers are recorded and never run: nothing here depends on the 1.2 s
    // rescan or the 700 ms close fallback, and running them would only add
    // noise.
    setTimeout: () => ++tid, clearTimeout() {}, setInterval: () => ++tid, clearInterval() {},
    getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    ResizeObserver: function () { this.observe = () => {}; },
    MutationObserver: MO,
    chrome: {
      runtime: {
        id: "x", lastError: null,
        sendMessage(m, cb) {
          sent.push(m);
          const reply = m && m.type === "checkUrl" ? (opts.checkUrl || { blocked: false }) : undefined;
          if (cb) setImmediate(() => cb(reply));
          return Promise.resolve(reply);
        },
        onMessage: { addListener(fn) { onMessage.push(fn); } },
        getURL: (p) => "chrome-extension://x/" + p
      },
      storage: { local: { get: async () => opts.stored || {}, set: async () => {} } }
    }
  };
  ctx.window = ctx;
  ctx.top = ctx;
  ctx.self = ctx;
  ctx.addEventListener = (type, fn, cap) => winListeners.push({ type, fn, capture: !!cap });
  ctx.removeEventListener = (type, fn, cap) => {
    const i = winListeners.findIndex((l) => l.type === type && l.fn === fn && l.capture === !!cap);
    if (i >= 0) winListeners.splice(i, 1);
  };
  vm.createContext(ctx);

  for (const f of man.content_scripts[0].js) {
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

  return { ctx, sent, onMessage, winListeners, observed, root, body, makeEl, click, fireAt, banners };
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
      check(!banner.isConnected && rm.length === 1 && rm[0].remember === true,
        "a real click dismisses the warning and asks the worker to remember it",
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

  console.log(fails === 0
    ? "PASS - a web page cannot dismiss, hide or silence Guardian's warning"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})().catch((e) => {
  console.log("  FAIL: threw: " + (e && e.stack));
  process.exit(1);
});
