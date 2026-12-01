// A small Chrome for end-to-end checks: the REAL background.js, the REAL
// page-scan.js (with its manifest dependencies) in one or more frames, and the
// REAL popup.js, each in its own vm context, with chrome messaging routed
// between them the way Chrome routes it.
//
// Used by test-pages/check-e2e.js. Every other test checks one part against a
// stub of the others, and that is exactly where this project's worst bugs hid:
// the worker, the page and the popup each passing their own tests while
// disagreeing about what "this page" meant, or the worker asking the page a
// question nothing in the page answered.
//
// Realistic senders: a content script's MessageSender has a tab id but NO tab
// url (Guardian has no "tabs" permission and no host permission for pages),
// and every frame load gets a fresh documentId. chrome.tabs.sendMessage honours
// {frameId, documentId}, rejects when the document is gone, and resolves
// undefined when a listener never answers.
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const ROOT = path.resolve(__dirname, "..", "..");
const rd = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");
const man = JSON.parse(rd("manifest.json"));
const EXT = "chrome-extension://x/";
const settle = async (n = 40) => { for (let i = 0; i < n; i++) await new Promise((r) => setImmediate(r)); };
const clone = (o) => (o === undefined ? undefined : JSON.parse(JSON.stringify(o)));

const SCAM_TEXT =
  "Your computer is infected with a virus. Windows Defender detected malware. " +
  "Call Microsoft support now on 1-800-555-0142 immediately. Do not turn off your computer.";

// ---------------------------------------------------------------- browser
function makeBrowser(seed) {
  const store = clone(seed || {});
  const session = {};
  const badge = new Map(); // tabId -> text
  const tabs = new Map(); // tabId -> { url, frames: [frame] }
  const W = { msg: null, updated: [], removed: [] };
  const log = [];

  const storageLocal = {
    get: async (k) => {
      const keys = k == null ? Object.keys(store) : Array.isArray(k) ? k : [k];
      const out = {};
      for (const n of keys) if (n in store) out[n] = clone(store[n]);
      return out;
    },
    set: async (o) => { Object.assign(store, clone(o)); },
    remove: async (k) => { for (const n of Array.isArray(k) ? k : [k]) delete store[n]; }
  };

  // deliver a message to every frame of a tab, first sendResponse wins
  // Real chrome.tabs.sendMessage semantics: optional {frameId, documentId};
  // a document that no longer exists, or no frame listening at all, REJECTS
  // ("Receiving end does not exist"); a listener that never answers resolves
  // undefined. Each frame gets a fresh documentId when it is (re)loaded.
  function toTab(tabId, msg, opts, cb) {
    if (typeof opts === "function") { cb = opts; opts = undefined; }
    const t = tabs.get(tabId);
    let frames = t ? t.frames : [];
    if (opts && opts.frameId !== undefined) frames = frames.filter((f) => f.frameId === opts.frameId);
    if (opts && opts.documentId !== undefined) frames = frames.filter((f) => f.documentId === opts.documentId);
    const live = frames.filter((f) => f.onMessage.length);
    if (!live.length) return cb ? setImmediate(() => cb(undefined, new Error("Receiving end does not exist"))) : undefined;
    let answered = false, kept = false;
    const resp = (v) => { if (!answered) { answered = true; if (cb) setImmediate(() => cb(v)); } };
    for (const f of live) {
      for (const fn of f.onMessage.slice()) {
        const r = fn(clone(msg), { id: "x" }, resp);
        if (r === true) kept = true;
      }
    }
    if (!answered && !kept && cb) setImmediate(() => cb(undefined));
  }

  // ---- worker
  const wctx = {
    console: { log() {}, warn() {}, error() {} },
    URL, URLSearchParams, structuredClone, AbortController,
    setTimeout, clearTimeout, setInterval: () => 0, clearInterval() {},
    fetch: async () => { throw new Error("no network in harness"); },
    chrome: {
      runtime: {
        id: "x", getURL: (p) => EXT + (p || ""),
        getManifest: () => ({ name: "Guardian", version: "test" }),
        getPlatformInfo: (cb) => cb({}),
        onMessage: { addListener: (f) => { W.msg = f; } },
        onInstalled: { addListener() {} }, onStartup: { addListener() {} }
      },
      storage: {
        local: storageLocal,
        session: {
          get: async (k) => { const o = {}; for (const n of Array.isArray(k) ? k : [k]) if (n in session) o[n] = clone(session[n]); return o; },
          set: async (o) => { Object.assign(session, clone(o)); },
          remove: async (k) => { for (const n of Array.isArray(k) ? k : [k]) delete session[n]; }
        }
      },
      alarms: { create() {}, onAlarm: { addListener() {} } },
      tabs: {
        onRemoved: { addListener: (f) => W.removed.push(f) },
        onUpdated: { addListener: (f) => W.updated.push(f) },
        sendMessage: (tabId, msg, opts) => new Promise((res, rej) => toTab(tabId, msg, opts, (v, err) => err ? rej(err) : res(v))),
        remove() {}
      },
      action: {
        setBadgeText: (o) => { badge.set(o.tabId, o.text); },
        setBadgeBackgroundColor() {}, setTitle() {}
      },
      notifications: { create() {} }
    }
  };
  wctx.importScripts = (...a) => { for (const f of a) vm.runInContext(rd(f), wctx, { filename: f }); };
  vm.createContext(wctx);
  vm.runInContext(rd("background.js"), wctx, { filename: "background.js" });

  // hooks.aiReply(msg, reply): stands in for the on-device model, so a test
  // can decide what it answers and WHEN (the race where an old "safe" took
  // down a newer caution needs the answer to arrive late).
  const hooks = {};
  function toWorker(msg, sender, cb) {
    log.push({ msg: clone(msg), sender: clone(sender) });
    if (hooks.aiReply && msg && msg.type === "aiCheck") {
      hooks.aiReply(clone(msg), (v) => { if (cb) setImmediate(() => cb(clone(v))); });
      return;
    }
    let done = false;
    const resp = (v) => { if (!done) { done = true; if (cb) setImmediate(() => cb(clone(v))); } };
    const kept = W.msg(clone(msg), sender, resp);
    if (kept !== true && !done && cb) { done = true; setImmediate(() => cb(undefined)); }
  }

  return { store, session, badge, tabs, W, wctx, toTab, toWorker, storageLocal, log, hooks };
}

// ---------------------------------------------------------------- stub DOM
function classesOf(sel) {
  const parts = String(sel).split(",").map((s) => s.trim());
  if (!parts.every((p) => /^\.[\w-]+$/.test(p))) return null;
  return parts.map((p) => p.slice(1));
}
function makeDom() {
  let root = null;
  const observers = [];
  const notify = () => queueMicrotask(() => { for (const o of observers) if (o.target) o.cb([], o); });
  function makeEl(tag) {
    const e = {
      tagName: String(tag).toUpperCase(), parentNode: null, children: [], attrs: {}, style: {},
      _class: "", _text: "", _listeners: [], id: "",
      classList: {
        add(...cs) { for (const c of cs) if (!e.classList.contains(c)) e._class = (e._class + " " + c).trim(); },
        remove(c) { e._class = e._class.split(/\s+/).filter((x) => x && x !== c).join(" "); },
        contains(c) { return e._class.split(/\s+/).includes(c); }
      },
      get className() { return e._class; }, set className(v) { e._class = String(v); },
      get textContent() { return e._text + e.children.map((c) => c.textContent).join(""); },
      set textContent(v) { e._text = String(v); e.children = []; },
      get innerText() { return e.textContent; }, set innerText(v) { e.textContent = v; },
      get isConnected() { let n = e; while (n.parentNode) n = n.parentNode; return n === root; },
      _detach(c) { const i = e.children.indexOf(c); if (i >= 0) e.children.splice(i, 1); c.parentNode = null; },
      appendChild(c) { if (c.parentNode) c.parentNode._detach(c); c.parentNode = e; e.children.push(c); notify(); return c; },
      insertBefore(c) { return e.appendChild(c); },
      remove() { if (!e.parentNode) return; e.parentNode._detach(e); notify(); },
      contains(n) { for (; n; n = n.parentNode) if (n === e) return true; return false; },
      closest(sel) { const cls = classesOf(sel); if (!cls) return null; for (let n = e; n; n = n.parentNode) if (n.classList && cls.some((c) => n.classList.contains(c))) return n; return null; },
      querySelectorAll(sel) { const cls = classesOf(sel); const out = []; if (!cls) return out; const walk = (n) => { for (const c of n.children) { if (cls.some((k) => c.classList.contains(k))) out.push(c); walk(c); } }; walk(e); return out; },
      querySelector(sel) { return e.querySelectorAll(sel)[0] || null; },
      matches() { return false; },
      addEventListener(type, fn, cap) { e._listeners.push({ type, fn, capture: !!cap }); },
      removeEventListener(type, fn) { e._listeners = e._listeners.filter((l) => !(l.type === type && l.fn === fn)); },
      setAttribute(k, v) { e.attrs[k] = String(v); }, getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
      removeAttribute(k) { delete e.attrs[k]; }, focus() {},
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
    };
    return e;
  }
  root = makeEl("html");
  return { makeEl, get root() { return root; }, observers };
}

// ---------------------------------------------------------------- a frame
// opts: url, frameId, text, password, demoHost, topWin, timers (run the page
// script's timers, so a change to the page is scanned again)
function loadFrame(B, tabId, opts) {
  const u = new URL(opts.url);
  const dom = makeDom();
  const root = dom.root;
  const head = dom.makeEl("head"), body = dom.makeEl("body");
  root.appendChild(head); root.appendChild(body);
  body._text = opts.text === undefined ? SCAM_TEXT : opts.text;
  const pwdEl = dom.makeEl("input");
  const meta = opts.demoHost ? { content: opts.demoHost } : null;
  const doc = {
    documentElement: root, head, body, title: opts.title || "Page",
    fullscreenElement: null, activeElement: null,
    createElement: dom.makeEl,
    querySelector: (sel) => {
      if (sel === 'input[type="password"]') return opts.password ? pwdEl : null;
      if (sel === 'meta[name="guardian-demo-hostname"]') return meta;
      if (sel === 'meta[name="guardian-practice"]') return null;
      return root.querySelector(sel);
    },
    querySelectorAll: (sel) => root.querySelectorAll(sel),
    addEventListener() {}
  };
  function MO(cb) { this.cb = cb; this.target = null; dom.observers.push(this); }
  MO.prototype.observe = function (t) { this.target = t; };
  MO.prototype.disconnect = function () { this.target = null; };
  const winListeners = [];
  const onMessage = [];
  const frameId = opts.frameId || 0;
  const documentId = "d" + frameId + "-" + (B.docSeq = (B.docSeq || 0) + 1);
  const sender = () => {
    // Realistic MessageSender for a content script with no "tabs" permission
    // and no host permission for the page: tab has id but NO url.
    const s = { id: "x", url: opts.url, frameId, tab: { id: tabId }, documentId };
    if (u.protocol !== "file:") s.origin = u.origin; else s.origin = "null";
    return s;
  };
  const ctx = {
    console, URL, navigator: { language: "en" }, document: doc,
    location: {
      protocol: u.protocol, hostname: u.hostname, href: opts.url, hash: u.hash,
      origin: u.protocol === "file:" ? "null" : u.origin,
      ancestorOrigins: opts.ancestors || [], replace() {}
    },
    sessionStorage: { getItem: () => null, setItem() {} },
    setTimeout: opts.timers ? (fn) => { setImmediate(fn); return 1; } : () => 0,
    clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    ResizeObserver: function () { this.observe = () => {}; },
    MutationObserver: MO,
    chrome: {
      runtime: {
        id: "x", lastError: null,
        sendMessage(m, cb) {
          if (cb) { B.toWorker(m, sender(), cb); return undefined; }
          return new Promise((res) => B.toWorker(m, sender(), res));
        },
        onMessage: { addListener(fn) { onMessage.push(fn); } },
        getURL: (p) => EXT + p
      },
      storage: { local: B.storageLocal }
    }
  };
  ctx.window = ctx; ctx.self = ctx;
  ctx.top = frameId === 0 ? ctx : (opts.topWin || {});
  ctx.addEventListener = (type, fn, cap) => winListeners.push({ type, fn, capture: !!cap });
  ctx.removeEventListener = (type, fn, cap) => { const i = winListeners.findIndex((l) => l.type === type && l.fn === fn && l.capture === !!cap); if (i >= 0) winListeners.splice(i, 1); };
  vm.createContext(ctx);
  for (const f of man.content_scripts[0].js) vm.runInContext(rd(f), ctx, { filename: f });

  function click(target, isTrusted) {
    const ev = { type: "click", target, isTrusted, defaultPrevented: false, _stop: false, _imm: false,
      preventDefault() { this.defaultPrevented = true; }, stopPropagation() { this._stop = true; },
      stopImmediatePropagation() { this._stop = true; this._imm = true; } };
    const run = (list, capture) => { for (const l of list.slice()) { if (l.type !== "click" || l.capture !== capture) continue; l.fn(ev); if (ev._imm) return true; } return ev._stop; };
    if (run(winListeners, true)) return ev;
    for (const l of target._listeners.slice()) { if (l.type !== "click") continue; l.fn(ev); if (ev._imm) return ev; }
    if (ev._stop) return ev;
    for (let n = target.parentNode; n; n = n.parentNode) if (run(n._listeners, false)) return ev;
    run(winListeners, false);
    return ev;
  }
  const frame = {
    ctx, onMessage, url: opts.url, frameId, documentId, root, body, click, opts,
    banners: () => root.querySelectorAll(".guardian-banner").filter((b) => b.attrs.role === "dialog"),
    strips: () => root.querySelectorAll(".guardian-caution"),
    // The page changed: wake the page script's observers, as the browser would.
    mutate: () => { for (const o of dom.observers.slice()) if (o.target) o.cb([], o); }
  };
  return frame;
}

// Navigate/reload a tab: Chrome fires onUpdated {status:"loading"} with NO url
// (no permission to see it), then the content scripts run at document_idle.
async function navigate(B, tabId, frames) {
  for (const f of B.W.updated) f(tabId, { status: "loading" }, { id: tabId });
  await settle();
  const t = { url: frames[0].url, frames: [] };
  B.tabs.set(tabId, t);
  const topWin = {};
  for (const fo of frames) t.frames.push(loadFrame(B, tabId, Object.assign({ topWin }, fo)));
  await settle(80);
  return t;
}

// ---------------------------------------------------------------- popup
const phtml = rd("popup/popup.html");
const PSCRIPTS = (phtml.match(/<script src="([^"]+)"/g) || []).map((s) => s.match(/src="([^"]+)"/)[1]).map((s) => path.posix.normalize(path.posix.join("popup", s)));
const ELEMENTS = [];
for (const m of phtml.matchAll(/<([a-z0-9]+)\b([^>]*)\bid="([^"]+)"([^>]*)>/g)) ELEMENTS.push({ tag: m[1], id: m[3], hidden: /\shidden(\s|$|=)/.test(" " + m[2] + " " + m[4] + " ") });
function pel(tag, id) {
  const listeners = {};
  const e = { tag, id: id || "", children: [], style: {}, attrs: {}, _text: "", className: "", hidden: false, disabled: false, checked: false, href: "", target: "", rel: "",
    classList: { add() {}, remove() {}, contains: () => false },
    appendChild(c) { e.children.push(c); return c; },
    setAttribute(k, v) { e.attrs[k] = String(v); }, getAttribute(k) { return k in e.attrs ? e.attrs[k] : null; },
    addEventListener(type, f) { (listeners[type] = listeners[type] || []).push(f); }, focus() {},
    async click() { await Promise.all((listeners.click || []).map((f) => f({ isTrusted: true }))); },
    get textContent() { return e._text + e.children.map((c) => c.textContent).join(""); },
    set textContent(v) { e._text = String(v); e.children = []; } };
  return e;
}
async function openPopup(B, tabId) {
  const els = {};
  for (const d of ELEMENTS) { els[d.id] = pel(d.tag, d.id); els[d.id].hidden = d.hidden; }
  const POPSENDER = { id: "x", url: EXT + "popup/popup.html" };
  const t = B.tabs.get(tabId);
  const ctx = {
    console, URL, Promise, Date, Math, JSON, Object, Set, Map, Array, String, Number, RegExp, Error,
    navigator: { language: "en" }, setTimeout: () => 0, clearTimeout() {},
    document: { documentElement: { lang: "" }, getElementById: (id) => els[id] || null, createElement: (tag) => pel(tag), createTextNode: (x) => { const n = pel("#text"); n.textContent = x; return n; } },
    chrome: {
      runtime: { id: "x", lastError: null, getManifest: () => ({ version: "test" }), getURL: (p) => EXT + (p || ""),
        sendMessage: (msg) => new Promise((res) => B.toWorker(msg, POPSENDER, res)) },
      // activeTab: the popup was opened by the person, so the url is readable.
      tabs: { query: async () => [{ id: tabId, url: t.url }],
        sendMessage: (id, msg, opts, cb) => { if (typeof opts === "function") { cb = opts; opts = undefined; } if (cb) { B.toTab(id, msg, opts, (v) => cb(v)); return undefined; } return new Promise((r, j) => B.toTab(id, msg, opts, (v, e) => e ? j(e) : r(v))); } },
      scripting: { executeScript: async () => {
        const top = t.frames.find((f) => f.frameId === 0);
        return [{ result: { title: top.ctx.document.title, hostname: top.ctx.location.hostname, text: top.body.textContent.slice(0, 20000), pwd: !!top.opts.password, email: false, links: [] } }];
      } },
      storage: { local: B.storageLocal }
    }
  };
  vm.createContext(ctx);
  for (const f of PSCRIPTS) vm.runInContext(rd(f), ctx, { filename: f });
  await settle(80);
  const T = (k, v) => ctx.guardianT(k, v);
  const KINDS = ["scam", "flagged", "ok", "partial", "careful", "signin", "remote", "links", "lookalike", "quiet", "cant"];
  const answer = () => {
    const a = els.answer;
    if (a.hidden) return "(none)";
    const main = a.children[0] ? a.children[0].textContent : "";
    return KINDS.find((k) => main === T("answer_" + k + "_main")) || "?:" + main;
  };
  const press = async () => { await els["check-btn"].click(); await settle(80); return answer(); };
  return { els, ctx, answer, press, T };
}

module.exports = { makeBrowser, navigate, openPopup, settle, SCAM_TEXT, loadFrame };
