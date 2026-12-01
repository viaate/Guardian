// The remote-control-tool caution, on a site like teamviewer.com.
//
//   node test-pages/check-remote.js
//
// It used to remember nothing, so it reappeared on every page of the site and
// after every click that loaded a new one. What a person learns from a warning
// that will not stay dismissed is to click warnings away without reading them,
// which is the exact habit this caution exists to interrupt.
//
// The dismissal is exercised THROUGH THE REAL PATH. The banner handles clicks
// in the capture phase on window and calls stopImmediatePropagation, so a
// listener added to the button never runs. A first attempt at this fix added
// exactly such a listener, and a test that called it directly passed while the
// caution kept coming back in the browser.
//
// So the click here goes through that capture handler itself, the way Chrome
// delivers it - and a made-up click (isTrusted false, what a page's own
// script produces with element.click()) goes first and must change nothing.
// Otherwise a support-scam page could "acknowledge" the caution for the
// person before they ever read it.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
process.chdir(ROOT);

let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);

const man = JSON.parse(fs.readFileSync("manifest.json", "utf8"));

function visit(alreadyAcknowledged, plantedDecoy) {
  const appended = [];
  const winListeners = []; // window.addEventListener calls, with capture flag

  function makeEl(tag) {
    const e = {
      tag, children: [], attrs: {}, style: {}, _class: "", _text: "", parentNode: null,
      classList: {
        add(c) { e._class = (e._class + " " + c).trim(); },
        remove() {},
        contains(c) { return e._class.split(/\s+/).includes(c); }
      },
      appendChild(c) { c.parentNode = e; e.children.push(c); return c; },
      insertBefore(c) { c.parentNode = e; e.children.push(c); return c; },
      setAttribute(k, v) { e.attrs[k] = v; },
      getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
      removeAttribute(k) { delete e.attrs[k]; },
      addEventListener() {},
      remove() {},
      // Parent links, so the banner's capture handler can find the button
      // that was clicked and confirm it belongs to this banner.
      contains(n) {
        for (; n; n = n.parentNode) if (n === e) return true;
        return false;
      },
      focus() {},
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; },
      // Real class matching, so guardianBuildBanner finds the actual buttons.
      querySelector(sel) {
        const want = sel.replace(/^\./, "").split(",")[0].trim();
        const walk = (n) => {
          for (const c of n.children) {
            if (c._class && c._class.split(/\s+/).includes(want)) return c;
            const found = walk(c);
            if (found) return found;
          }
          return null;
        };
        return walk(e);
      },
      querySelectorAll() { return []; },
      closest(sel) {
        const want = sel.split(",").map((s) => s.trim().replace(/^\./, ""));
        for (let n = e; n; n = n.parentNode) {
          if (n._class && want.some((w) => n._class.split(/\s+/).includes(w))) return n;
        }
        return null;
      },
      get className() { return e._class; },
      set className(v) { e._class = v; },
      get textContent() { return e._text; },
      set textContent(v) { e._text = v; },
      get innerText() { return e._text; },
      set innerText(v) { e._text = v; },
      isConnected: true
    };
    return e;
  }

  const root = makeEl("html");
  root.appendChild = (c) => { appended.push(c); return c; };
  const doc = {
    documentElement: root, body: makeEl("body"), head: makeEl("head"),
    title: "TeamViewer", createElement: makeEl,
    // plantedDecoy: the page already holds its own element named
    // .guardian-banner, which used to stop the caution being drawn at all.
    querySelector: (sel) =>
      plantedDecoy && sel.includes("guardian-banner") ? makeEl("div") : null,
    querySelectorAll: () => [], addEventListener() {},
    appendChild(c) { appended.push(c); return c; }
  };

  const session = {};
  if (alreadyAcknowledged) session["guardian-remote-ok"] = "1";

  const ctx = {
    console, URL, navigator: { language: "en" }, document: doc,
    location: {
      protocol: "https:", hostname: "www.teamviewer.com",
      href: "https://www.teamviewer.com/download", hash: ""
    },
    sessionStorage: {
      getItem: (k) => (k in session ? session[k] : null),
      setItem(k, v) { session[k] = v; }
    },
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    ResizeObserver: function () { this.observe = () => {}; },
    MutationObserver: function () { this.observe = () => {}; this.disconnect = () => {}; },
    chrome: {
      runtime: {
        id: "x", lastError: null,
        sendMessage: (m, cb) => { if (cb) cb(undefined); },
        onMessage: { addListener() {} },
        getURL: (p) => "chrome-extension://x/" + p
      },
      storage: { local: { get: async () => ({}) } }
    }
  };
  ctx.window = ctx; ctx.window.top = ctx; ctx.window.self = ctx;
  ctx.window.addEventListener = (type, fn, capture) =>
    winListeners.push({ type, fn, capture: !!capture });
  ctx.window.removeEventListener = () => {};
  vm.createContext(ctx);

  for (const f of man.content_scripts[0].js) {
    try {
      vm.runInContext(fs.readFileSync(f, "utf8"), ctx, { filename: f });
    } catch (e) {
      bad("threw in " + f + ": " + e.message);
      return { count: 0, session, dismiss: null, click: () => {} };
    }
  }

  const banner = appended[0] || null;
  const dismiss = banner ? banner.querySelector(".guardian-btn-secondary") : null;

  // A click as Chrome delivers it: window capture-phase listeners first.
  function click(target, isTrusted) {
    const ev = {
      type: "click", target, isTrusted, _imm: false,
      preventDefault() {}, stopPropagation() {},
      stopImmediatePropagation() { this._imm = true; }
    };
    for (const l of winListeners.slice()) {
      if (l.type !== "click" || !l.capture) continue;
      l.fn(ev);
      if (ev._imm) break;
    }
  }
  return { count: appended.length, session, dismiss, click };
}

const first = visit(false);
first.count > 0 ? ok("a first visit to teamviewer.com shows the caution")
                : bad("the caution never appeared");

if (!first.dismiss) {
  bad("the caution has no dismiss button");
} else if (typeof first.dismiss.__guardianRun !== "function") {
  bad("the dismiss button has no action attached");
} else {
  // The page's own script "pressing" continue: must record nothing.
  try {
    first.click(first.dismiss, false);
  } catch (e) {
    bad("a made-up click threw: " + e.message);
  }
  first.session["guardian-remote-ok"] === undefined
    ? ok("a click made up by the page's own script acknowledges nothing")
    : bad("the page acknowledged the caution for the person, with no real click");

  // The person pressing it, through the banner's capture-phase handler.
  try {
    first.click(first.dismiss, true);
  } catch (e) {
    bad("dismissing threw: " + e.message);
  }
  first.session["guardian-remote-ok"] === "1"
    ? ok("pressing continue records the acknowledgement")
    : bad("pressing continue recorded nothing, so the caution will come back");
}

const decoy = visit(false, true);
decoy.count > 0 ? ok("a page holding a fake .guardian-banner still gets the caution")
                : bad("a planted .guardian-banner element stopped the caution appearing");

const later = visit(true);
later.count === 0 ? ok("later pages on the same site stay quiet")
                  : bad("the caution came back after being dismissed (" + later.count + ")");

console.log(fails === 0 ? "PASS - the remote-tool caution asks once per visit"
                        : "FAIL (" + fails + ")");
process.exit(fails === 0 ? 0 : 1);
