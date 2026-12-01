// Structural checks on the popup and the warning banner.
//
//   node test-pages/check-ui.js
//
// These assert shape, not detection: one action button whose label and effect
// match the state of the site, a button flow that always reaches an answer,
// and warning UI that a keyboard or screen-reader user can actually use.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
const read = (f) => fs.readFileSync(path.join(ROOT, f), "utf8");
const js = read("popup/popup.js");
const html = read("popup/popup.html");
const str = read("data/strings.js");
const det = read("content/detector.js");
const css = read("banner/banner.css");

let fails = 0;
const bad = (m) => { fails++; console.log("FAIL: " + m); };

// --- the popup's single action button ---------------------------------------
// Changed in 1.2.0: the softened state ("one dismissal") now has a second,
// deliberately different control - "Stop the reminders", with a yes/no
// confirmation - because going fully quiet moved OFF the page, where a scam
// page's own script could press it. Those three buttons are hidden until that
// one state, and are excluded here; the rule this guards (never two buttons
// that mean the same thing) still holds for everything else.
const SOFT_ONLY = ["silence-btn", "silence-yes", "silence-no"];
const everyButton = html.match(/<button[^>]*>/g) || [];
const always = everyButton.filter((b) => !SOFT_ONLY.some((id) => b.includes('id="' + id + '"')));
if (always.length !== 2) bad("expected 2 buttons (the check + one action), found " + always.length);
if (everyButton.length !== 2 + SOFT_ONLY.length) bad("an unexpected extra button: " + everyButton.length);
if (!/<button id="silence-btn"[^>]*\bhidden\b/.test(html)) bad("the silence button is not hidden by default");
if (!/<div id="silence-confirm"[^>]*\bhidden\b/.test(html)) bad("the silence confirmation is not hidden by default");
if (html.includes("quiet-undo")) bad("a second action button is back");
// Only the soft state, its 'No', and the "This website is not a scam" offer
// on a warned page may reveal it (check-popup-verdicts.js and check-e2e.js run
// these). The offer has to stay behind guardianOfferNotScam's conditions.
if ((js.match(/silenceBtn\.hidden = false/g) || []).length !== 3) {
  bad("the silence button is revealed somewhere other than the soft state, its 'No' and the not-a-scam offer");
}
{
  const offer = js.slice(js.indexOf("function guardianOfferNotScam"));
  // Up to the function's closing brace at the start of a line.
  const end = offer.search(/^}/m);
  const body = end > 0 ? offer.slice(0, end) : "";
  for (const cond of ["guardianTabFlagged", "guardianTabSoftenable", 'siteState !== "none"', "guardianNoPageHere"]) {
    if (!body.includes(cond)) bad("the not-a-scam offer no longer checks " + cond);
  }
  if (!body.includes("silenceBtn.hidden = false")) bad("the not-a-scam offer is not where the button is revealed");
}

// The download cover names the site its undo would stop covering buttons on,
// which only works if the page scanner passes the site along.
if (!/guardianBuildAdCover\(destHost, kind, \(\) => undoNeutralization\(\), hostname\)/.test(read("content/page-scan.js"))) {
  bad("page-scan no longer passes the site to the download cover's undo");
}

for (const [name, frag] of [
  ["state helper", "async function guardianSiteState"],
  ["state comes from the worker", 'type: "siteState"'],
  ["soft state", "popup_soft_here"],
  ["silencing asks the worker", '"silenceSite"'],
  ["not-a-scam asks the worker", '"softenSite"'],
  ["quiet label", "popup_quiet_undo"],
  ["reported label", "popup_report_undo"],
  ["neutral label", 'guardianT("popup_report")'],
  ["quiet undo clears the dismissal", 'type: "clearDismissals"'],
  ["reported undo WITHDRAWS the report", 'type: "withdrawReport"'],
  ["neutral action reports", 'type: "reportScam"']
]) if (!js.includes(frag)) bad("missing " + name);

// Withdrawing a report must not also record a dismissal, or undoing a report
// leaves the site quieter than one that was never reported.
const reportedBranch = js.slice(js.indexOf('if (siteState === "reported")'),
                                js.indexOf('await chrome.runtime.sendMessage({ type: "reportScam"'));
if (reportedBranch.includes('"reportMistake"')) {
  bad("withdrawing a report still records a dismissal");
}

// --- the button always answers ---------------------------------------------
const handler = js.slice(js.indexOf("checkBtn.addEventListener"), js.indexOf("// Report this page as a scam"));
if (!handler.includes("const direct = await guardianCollectDirect")) bad("does not read the page directly");
// In the MAIN flow (after the trusted-host branch, which legitimately asks the
// page first) the direct read must come before the content-script question.
// Changed in round 3: the direct read now happens BEFORE the blocklist check
// (whether the page asks for a password decides whether even a listed page
// may be answered "quiet"), so slicing from "// Reported-scam blocklist." no
// longer contained the read at all and this check passed without testing
// anything. It is measured from the start of the main flow instead.
const mainFlow = handler.slice(handler.indexOf("const quietState"));
if (mainFlow.indexOf("guardianCollectDirect") < 0 ||
    mainFlow.indexOf("guardianCollectDirect") > mainFlow.indexOf("guardianAskPage")) {
  bad("asks the content script before reading the page");
}
if (!handler.includes("} catch (e) {")) bad("no outer catch: an error leaves the button spinning");
if (/sendMessage\([^)]*,\s*async \(/.test(handler)) bad("an async callback outside the try/catch");
if ((handler.match(/return (showAnswer|verdict)\(/g) || []).length < 8) bad("some path may not answer");
if (!js.includes("const WARNINGS = new Set")) bad("the quiet state is not limited to warnings");

// A trusted host must still be asked about before being called safe: Gmail is
// on the trusted list and the open message is the whole question.
// Changed in 1.2.0: the branch now asks the worker about the person's own
// page-scoped report first, so it is longer than the fixed 400 characters this
// used to look at. It is measured up to the end of the branch instead.
const allowStart = handler.indexOf("guardianIsAllowlisted(host)");
const allowBranch = handler.slice(allowStart, handler.indexOf("const quietState", allowStart));
if (!allowBranch.includes("guardianAskPage")) {
  bad("a trusted host answers OK without looking at the page");
}
if (allowBranch.indexOf('type: "checkUrl"') < 0 ||
    allowBranch.indexOf('type: "checkUrl"') > allowBranch.indexOf('showAnswer("ok")')) {
  bad("a trusted host answers OK without asking about the person's own report");
}
// An AI "safe" must never outrank the rules' own warning signs (F4).
const tail = handler.slice(handler.indexOf("result.score >= 4"));
if (handler.indexOf("result.score >= 4") < 0 ||
    tail.indexOf('verdict("careful")') < 0 ||
    handler.indexOf('ai.verdict === "safe") return showAnswer("ok")') < handler.indexOf("result.score >= 4")) {
  bad("an AI 'safe' can still override a rules score of 4 or more");
}
if (!handler.includes('showAnswer("partial")')) bad("an unfinished check can still answer green");

// guardianAskPage must never hang or throw
const ask = js.slice(js.indexOf("function guardianAskPage"), js.indexOf("async function guardianCollectDirect"));
if (!ask.includes("setTimeout")) bad("guardianAskPage can hang on a dead tab");
if (!ask.includes("try {")) bad("guardianAskPage can throw on a stale context");

// --- the warning banner is usable without a mouse --------------------------
for (const [name, frag] of [
  ["dialog role", 'setAttribute("role", "dialog")'],
  ["modal semantics", 'aria-modal'],
  ["labelled by its heading", "aria-labelledby"],
  ["focus moved into the warning", ".focus("],
  ["keyboard is kept inside", '"Tab"']
]) if (!det.includes(frag)) bad("warning banner: missing " + name);

// ...and readable when the text is large or the screen is small
if (!/\.guardian-banner\s*{[^}]*overflow-y:\s*auto/s.test(css)) {
  bad("warning banner cannot scroll: on a small screen the exit button is unreachable");
}

// --- strings exist in both languages ---------------------------------------
const ctx = { console, navigator: { language: "en" } };
vm.createContext(ctx);
vm.runInContext(str + "\nglobalThis.EN=GUARDIAN_STRINGS.en;globalThis.ES=GUARDIAN_STRINGS.es;", ctx, { filename: "s.js" });
for (const m of js.match(/guardianT\(\s*"([a-z0-9_]+)"/g) || []) {
  const k = m.match(/"([a-z0-9_]+)"/)[1];
  if (!k.endsWith("_") && !(k in ctx.EN)) bad("popup uses a missing string: " + k);
}

// The popup shows page-derived text (hosts, addresses, warning reasons). It
// must only ever go in as text.
if (/\.innerHTML\s*=/.test(js)) bad("the popup writes innerHTML");

// Per-press state must be cleared, or one page's findings appear under the
// next page's answer.
const press = js.slice(js.indexOf("checkBtn.addEventListener"), js.indexOf("async function guardianDoReportAction"));
if (!/guardianAnswerSignals = \[\]/.test(press)) bad("findings are not cleared between presses");
if (!/guardianCantReason = ""/.test(press)) bad("the failure reason is not cleared between presses");

console.log(fails === 0 ? "PASS - popup and warning UI are structurally sound"
                        : "FAIL (" + fails + ")");
process.exit(fails === 0 ? 0 : 1);
