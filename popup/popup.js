// Guardian popup: stats plus the big "Is this a scam?" button.
// All user-facing text comes from data/strings.js (English/Spanish).

function startOfWeek() {
  const now = new Date();
  const day = now.getDay(); // 0 = Sunday
  const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - day);
  return start.getTime();
}

function localizeStatic() {
  // Without this a screen reader reads Spanish text with English pronunciation
  // rules, which is close to unintelligible.
  try {
    document.documentElement.lang = guardianLang();
  } catch (e) {
    // guardianLang unavailable: leave the document as-is
  }
  document.getElementById("label-blocked").textContent = guardianT("popup_blocked");
  document.getElementById("label-week").textContent = guardianT("popup_week");
  document.getElementById("label-websites").textContent = guardianT("popup_websites");
  document.getElementById("label-emails").textContent = guardianT("popup_emails");
  document.getElementById("check-hint").textContent = guardianT("popup_hint");
  // Say which build this is. Without it there is no way to tell a fix that
  // does not work from a fix that is not loaded - and Chrome does not reload
  // an unpacked extension on its own, so those look identical.
  let ver = "";
  try {
    ver = chrome.runtime.getManifest().version;
  } catch (e) {
    ver = "?";
  }
  document.getElementById("footer-note").textContent =
    guardianT("popup_footer") + "  v" + ver;
  document.getElementById("adshield-label").textContent =
    guardianT("popup_adshield_label");
  reportBtn.textContent = guardianT("popup_report");
  silenceBtn.textContent = guardianT("popup_silence");
  silenceYes.textContent = guardianT("popup_silence_yes");
  silenceNo.textContent = guardianT("popup_silence_no");
  setButtonLabel();
}

function setButtonLabel() {
  const lines = guardianT("popup_button").split("|");
  checkBtn.textContent = "";
  lines.forEach((line, i) => {
    if (i > 0) checkBtn.appendChild(document.createElement("br"));
    checkBtn.appendChild(document.createTextNode(line));
  });
}

async function renderStats() {
  const { stats } = await chrome.storage.local.get("stats");
  const s = stats || { totalBlocked: 0, bySource: {}, log: [] };

  document.getElementById("total").textContent = s.totalBlocked || 0;
  document.getElementById("websites").textContent = (s.bySource && s.bySource.website) || 0;
  document.getElementById("emails").textContent = (s.bySource && s.bySource.email) || 0;

  // From the per-day counters, not the log: the log keeps only the newest 50
  // entries, so past 50 the week's total started going DOWN as Guardian did
  // more. Falls back to the log for installs that predate the counters.
  const weekStart = startOfWeek();
  let weekCount = 0;
  if (s.byDay && Object.keys(s.byDay).length) {
    for (const d of Object.keys(s.byDay)) {
      if (new Date(d + "T00:00:00").getTime() >= weekStart) weekCount += s.byDay[d];
    }
  } else {
    weekCount = (s.log || []).filter((e) => e.time >= weekStart).length;
  }
  document.getElementById("week").textContent = weekCount;
}

// ---------------------------------------------------------------------------
// The big button. Answers must be simple, confident, and non-technical.
// ---------------------------------------------------------------------------

const checkBtn = document.getElementById("check-btn");
const answerEl = document.getElementById("answer");

const ANSWER_STYLES = {
  scam: "answer-scam",
  // The tab Guardian already warned about. Shown red the moment the popup
  // opens, because the page itself can hide or delete the on-page warning.
  flagged: "answer-scam",
  ok: "answer-ok",
  // Nothing was found, but the check did not finish (usually: no on-device AI
  // on this computer). Never green: green has to mean the check passed, not
  // that it never ran.
  partial: "answer-partial",
  careful: "answer-careful",
  signin: "answer-careful",
  remote: "answer-careful",
  links: "answer-careful",
  lookalike: "answer-careful",
  // The same "you said this is fine" answer when that decision covered one page.
  quiet_page: "answer-careful",
  quiet: "answer-careful",
  cant: "answer-careful"
};

// Why the check could not be completed, when it could not. Kept because
// "We could not check this page" with no reason is a dead end for the person
// AND for anyone trying to fix it: a silent catch means nothing in the
// console either.
let guardianCantReason = "";
// Findings shown under the current answer, rebuilt for each press.
let guardianAnswerSignals = [];

// What Guardian actually noticed, in plain language.
function guardianBuildSignals(facts, result, opts) {
  const out = [];
  if (opts && opts.listed) {
    out.push(guardianT(opts.self ? "signal_reported_self" : "signal_reported"));
  }
  if (typeof guardianAddressSignals === "function" && facts && facts.hostname) {
    for (const t of guardianAddressSignals(facts.hostname)) out.push(t);
  }
  if (facts && facts.pwd) out.push(guardianT("signal_password"));
  if (facts && facts.pwd && facts.insecure) out.push(guardianT("signal_insecure"));
  for (const c of (result && result.categories) || []) {
    const key =
      typeof GUARDIAN_SIGNAL_KEYS !== "undefined" ? GUARDIAN_SIGNAL_KEYS[c] : null;
    if (key) out.push(guardianT(key));
  }
  return [...new Set(out)];
}

// Which answer is on screen ("" for none), so an action that takes back a
// warning can also take back the "Guardian warned you about this page" above it.
let guardianAnswerKind = "";

function showAnswer(kind, vars) {
  guardianAnswerKind = kind;
  answerEl.className = ANSWER_STYLES[kind];
  answerEl.textContent = "";
  const main = document.createElement("div");
  main.className = "answer-main";
  main.textContent = guardianT("answer_" + kind + "_main", vars);
  const sub = document.createElement("div");
  sub.className = "answer-sub";
  sub.textContent = guardianT("answer_" + kind + "_sub", vars);
  answerEl.appendChild(main);
  answerEl.appendChild(sub);

  // The findings behind the answer. A bare "This is a SCAM" asks the person to
  // take a verdict on trust; heuristics are sometimes wrong, and someone who
  // can see WHY can weigh it for themselves.
  if (guardianAnswerSignals.length) {
    const list = document.createElement("ul");
    list.className = "answer-signals";
    guardianAnswerSignals.slice(0, 4).forEach((t) => {
      const li = document.createElement("li");
      li.textContent = t;
      list.appendChild(li);
    });
    answerEl.appendChild(list);
  }
  if (kind === "cant" && guardianCantReason) {
    const why = document.createElement("div");
    why.className = "answer-why";
    why.textContent = guardianCantReason;
    answerEl.appendChild(why);
  }
  answerEl.hidden = false;
  checkBtn.disabled = false;
  setButtonLabel();
}

// A page that gates its content behind third-party sign-in and is not a
// trusted site is exactly how fake-recruiter credential scams start. The
// person pressed this button because something felt off, so the button
// leans cautious: a real all-clear here would be wrong.
const SIGNIN_GATE_RE =
  /(sign in with google|continue with google|log ?in with google|sign in with microsoft|continue with microsoft|inicia sesión con google|continúa con google|iniciar sesión con google)/i;

// Judge where a page's links LEAD, not just how the page reads. Two sources of
// evidence, both high-confidence:
//   1. the reported-scam feed, checked locally in the service worker
//   2. a high-confidence look-alike address (paypa1.com, paypal.com.evil.net)
//
// Deliberately nothing weaker. Anything applied to eighty links at once has
// eighty chances to be wrong, so the ordinary edit-distance typosquat test -
// fine for judging one page's own address - is excluded here on purpose.
// See guardianLookalikeHost in content/detector.js.
async function checkPageLinks(links) {
  if (!Array.isArray(links) || !links.length) return null;

  const hostOf = (u) => {
    try {
      return new URL(u).hostname.toLowerCase();
    } catch (e) {
      return "";
    }
  };

  // 1. The threat feed. One round trip for the whole page.
  try {
    const resp = await chrome.runtime.sendMessage({
      type: "checkUrlsEach",
      urls: links.slice(0, 80)
    });
    if (resp && resp.bad && resp.bad.length) {
      // Name the hop that actually matched the feed, never the click wrapper
      // in front of it.
      const h = (resp.badHosts && resp.badHosts[0]) || hostOf(resp.bad[0]);
      if (h) return { kind: "links", vars: { host: h } };
    }
  } catch (e) {
    // worker asleep or unavailable: fall through to the local check
  }

  // 2. Local look-alike check. No network, no round trip.
  for (const u of links) {
    const h = hostOf(u);
    if (!h) continue;
    const target = guardianLookalikeHost(h);
    if (target) return { kind: "lookalike", vars: { host: h, target } };
  }
  return null;
}

// Read what is needed straight from the page, for tabs whose content script
// is missing or cut off.
//
// Deliberately a FUNCTION rather than re-injecting the script files: the files
// declare top-level consts, and running them a second time in a world that
// already has them throws a SyntaxError that kills the injection. A function
// gets a fresh scope every time. It collects facts only; the scoring happens
// here in the popup, which already loads the same engine.
// Ask the content script, if there is one. Never throws, never blocks an
// answer: resolves to null when nothing replies.
//
// The TOP frame only (frameId 0). Without a frameId every frame in the tab
// gets the question and the first reply wins - and that could be an advert or
// widget iframe whose text reads like a scam, which page-scan deliberately
// keeps silent because a sub-frame may not warn about the page around it. On
// a trusted site the top frame says nothing unless it was flagged, so the
// sub-frame's "scam" was the ONLY reply, and the popup called YouTube a scam.
// A sub-frame that really may warn (a fake login window) relays its warning to
// the top frame, so the top frame's answer still carries it.
function guardianAskPage(tabId) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (!done) {
        done = true;
        resolve(v);
      }
    };
    setTimeout(() => finish(null), 400); // a dead tab never calls back
    try {
      chrome.tabs.sendMessage(tabId, { type: "guardianCollect" }, { frameId: 0 }, (r) => {
        void chrome.runtime.lastError;
        finish(r || null);
      });
    } catch (e) {
      finish(null);
    }
  });
}

async function guardianCollectDirect(tabId) {
  if (!chrome.scripting || !chrome.scripting.executeScript) {
    guardianCantReason = "the scripting permission is not active: reload Guardian in chrome://extensions";
    return null;
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => {
        const links = [];
        const seen = new Set();
        for (const a of document.querySelectorAll("a[href]")) {
          if (!/^https?:$/.test(a.protocol)) continue;
          const u = a.href.split("#")[0];
          if (u.length > 2048 || seen.has(u)) continue;
          seen.add(u);
          links.push(u);
          if (links.length >= 80) break;
        }
        return {
          title: document.title,
          hostname: location.hostname,
          text: (document.body ? document.body.innerText : "").slice(0, 20000),
          pwd: !!document.querySelector('input[type="password"]'),
          email: !!document.querySelector(
            'input[type="email"], input[autocomplete="username"]'
          ),
          links
        };
      }
    });
    if (results && results[0] && results[0].result) return results[0].result;
    guardianCantReason = "the page returned nothing to check";
    return null;
  } catch (e) {
    // no permission for this tab, or a page Chrome forbids scripting on
    guardianCantReason = String((e && e.message) || e).slice(0, 140);
    return null;
  }
}

checkBtn.addEventListener("click", async () => {
  // A press always wins over the "already warned" answer drawn on open, even
  // if that answer arrives late.
  guardianPressed = true;
  answerEl.hidden = true;
  checkBtn.disabled = true;
  checkBtn.textContent = guardianT("popup_checking");
  // Cleared for every press: otherwise the previous page's findings are shown
  // underneath this page's answer.
  guardianAnswerSignals = [];
  guardianCantReason = "";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = (tab && tab.url) || "";
    if (!tab || tab.id === undefined || !/^(https?|file):/.test(url)) {
      guardianCantReason = !tab
        ? "no active tab"
        : tab.id === undefined
          ? "the tab has no id"
          : url
            ? "not an ordinary web page (" + url.split(":")[0] + ":)"
            : "the tab's address is not readable";
      return showAnswer("cant");
    }

    let host = "";
    try {
      host = new URL(url).hostname;
    } catch {}

    // Remote-control tool sites get the stop-and-think answer even before
    // the trusted-list check (Chrome Remote Desktop lives on google.com).
    if (
      typeof GUARDIAN_REMOTE_TOOLS !== "undefined" &&
      GUARDIAN_REMOTE_TOOLS.some((d) => host === d || host.endsWith("." + d))
    ) {
      return showAnswer("remote");
    }

    // A trusted site still gets ASKED before being called safe. Gmail is on
    // the trusted list, so this used to answer "looks OK" for mail.google.com
    // without once looking at the message on screen - which is the only thing
    // the person could possibly be asking about.
    if (guardianIsAllowlisted(host)) {
      // The person's own report, or a feed entry, for THIS page comes first.
      // This branch used to answer before anyone asked the worker, so a
      // phishing Google Form the person had reported themselves still got
      // "looks OK". The worker matches trusted hosts by exact page only, so
      // asking here cannot put a warning on every other page of the site.
      let listed = null;
      try {
        listed = await chrome.runtime.sendMessage({ type: "checkUrl", href: url });
      } catch (e) {
        // worker unavailable: fall back to asking the page
      }
      if (listed && listed.blocked) {
        guardianAnswerSignals = guardianBuildSignals(null, null, {
          listed: true,
          self: listed.source === "you"
        });
        return showAnswer("scam");
      }
      const onPage = await guardianAskPage(tab.id);
      if (onPage && onPage.isScam) return showAnswer("scam");
      return showAnswer("ok");
    }

    // Has the person already told Guardian this site is fine? Noted, but NOT
    // acted on yet: answering "you said this is all right" instead of a
    // verdict answers a question nobody asked. It only matters if Guardian
    // would otherwise warn - see verdict() below. A softened site (one
    // dismissal) counts as well as a fully quiet one.
    const quietSite = await guardianSiteState(url);
    const quietState = quietSite.state;
    const quietHere = quietState === "soft" || quietState === "quiet";

    // Read the page DIRECTLY. This used to ask the page's content script and
    // only fall back to reading the page when that produced nothing - which
    // meant any tab open before the extension was installed or reloaded got
    // "We could not check this page", because Chrome never re-injects into
    // existing tabs. Reading the page first has no such dependency: it works
    // on a tab that has been open for a week.
    //
    // Read before the blocklist answer too, because even that answer depends
    // on one fact from the page: whether it asks for a password (below).
    const direct = await guardianCollectDirect(tab.id);

    // Guardian's answer, honouring an earlier "this is not a scam" - but only
    // where it changes anything. A clean page still answers "looks all right";
    // there is no reason to bring up an old click about a site that is fine.
    //
    // Never for a scam on a page that asks for a password. The page scanner
    // never softens those (that is where the money goes), so it is showing the
    // full warning right now - and the popup used to answer underneath it
    // "Guardian is staying quiet because you said this website is fine",
    // which was simply untrue.
    const WARNINGS = new Set(["scam", "careful", "signin", "links", "lookalike"]);
    const pwdHere = !!(direct && direct.pwd);
    const verdict = (kind, vars) =>
      showAnswer(
        quietHere && WARNINGS.has(kind) && !(kind === "scam" && pwdHere)
          ? (quietSite.scope === "page" ? "quiet_page" : "quiet")
          : kind,
        vars
      );

    // Reported-scam blocklist.
    const bl = await chrome.runtime.sendMessage({ type: "checkUrl", href: url });
    if (bl && bl.blocked) return verdict("scam");

    // The content script is still worth asking, but only for the things it
    // alone knows: whether it already flagged this page, and whether this is a
    // remote-control tool. It is never required for an answer.
    const page = await guardianAskPage(tab.id);
    if (page && page.remoteTool) return showAnswer("remote");
    if (page && page.isScam) return verdict("scam");

    if (!direct && !page) {
      // Nothing could be read at all: a page Chrome forbids extensions on.
      // The address is still something.
      const look = guardianLookalikeHost(host);
      if (look) return verdict("lookalike", { host, target: look });
      return showAnswer("cant");
    }

    const facts = direct || {
      title: page.title,
      hostname: page.hostname,
      text: page.text,
      pwd: false,
      email: false,
      links: page.links || []
    };

    const result = guardianAnalyze({
      title: facts.title,
      text: facts.text,
      hostname: facts.hostname,
      hasPasswordField: facts.pwd,
      hasEmailInput: facts.email,
      insecureLogin: /^http:/.test(url) && facts.pwd,
      isEmail: false
    });
    if (result.isScam) return verdict("scam");

    let ai = null;
    try {
      ai = await chrome.runtime.sendMessage({
        type: "aiCheck",
        title: String(facts.title || "").slice(0, 200),
        text: String(facts.text || "").slice(0, 3000),
        hostname: facts.hostname,
        reputation: guardianReputationSummary(facts.hostname),
        category: ""
      });
    } catch (e) {
      // model unavailable: answer from the heuristics
    }
    if (ai && ai.verdict === "scam") return verdict("scam");

    // Where the page's links actually lead.
    const badLink = await checkPageLinks(facts.links || []);
    if (badLink) return verdict(badLink.kind, badLink.vars);

    if (SIGNIN_GATE_RE.test(facts.text || "")) return verdict("signin");

    // The rules found real warning signs. The AI saying "safe" does NOT
    // override this: it used to, and a real phishing page with a rules score
    // of 4 got a green "looks OK" because a small model liked its wording.
    if (result.score >= 4) return verdict("careful");

    // Green only when the full check ran AND came back clean.
    if (ai && ai.verdict === "safe") return showAnswer("ok");

    // The rules found nothing, but the AI did not answer (most computers have
    // no on-device model). That is not the same as "safe", and a person
    // cannot tell the two apart if both are green.
    return showAnswer("partial");
  } catch (e) {
    guardianCantReason = String((e && e.message) || e).slice(0, 140);
    showAnswer("cant");
  }
});

// ---------------------------------------------------------------------------
// Report this page as a scam. Adds the site to the person's own blocklist
// immediately (protects them going forward) and offers to forward it to a
// public database that protects everyone.
// ---------------------------------------------------------------------------

const reportBtn = document.getElementById("report-btn");
const reportDone = document.getElementById("report-done");

async function currentTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

reportBtn.addEventListener("click", async () => {
  // Pending and failure states, so an action that silently failed cannot look
  // like one that worked. Guardian's whole job is telling someone the truth
  // about what happened.
  const label = reportBtn.textContent;
  reportBtn.disabled = true;
  reportBtn.textContent = guardianT("popup_working");
  try {
    await guardianDoReportAction();
    guardianActionCount++;
  } catch (e) {
    reportBtn.disabled = false;
    reportBtn.textContent = label;
    reportDone.textContent = guardianT("popup_failed");
    reportDone.hidden = false;
    // Disabling the button dropped the keyboard focus on the floor; put it
    // back on the button, which is the thing to press again.
    guardianFocus(reportBtn);
  }
});

// Move keyboard focus to what the person should meet next. Without it, every
// action here hid the control that had focus and left a keyboard or
// screen-reader user stranded at the top of the popup. #report-done carries
// tabindex="-1" in popup.html so it can take focus without becoming a tab stop.
function guardianFocus(el) {
  try {
    if (el && !el.hidden) el.focus();
  } catch (e) {
    // focus is a nicety
  }
}

// Gmail keeps every view after the "#", so it has no page of its own to
// report: guardianPageKey gives "" for every Gmail address.
function guardianIsGmail(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  return h === "mail.google.com" || h.endsWith(".mail.google.com");
}

// A page that cannot be reported on its own: the homepage of a trusted or a
// shared host, and every Gmail view. Mirrors the worker's rule exactly (the
// same two functions from data/page-key.js), so the button is never offered
// where the worker would only refuse it with "That did not work".
function guardianNoPageToReport(u) {
  return (
    !!u &&
    /^https?:$/.test(u.protocol) &&
    guardianPageScopedHost(u.hostname, guardianIsAllowlisted) &&
    guardianPageKey(u.href) === ""
  );
}

// The "Guardian warned you about this page" answer is the worker's tab flag.
// Once the person has withdrawn the report or told Guardian to stop warning
// here, the worker clears that flag (the message carries the tabId), and the
// red answer must go with it rather than sit above "Guardian will stop
// warning you".
let guardianFlagWithdrawn = false;
function guardianDropFlaggedAnswer() {
  guardianFlagWithdrawn = true;
  if (guardianAnswerKind !== "flagged") return;
  answerEl.hidden = true;
  answerEl.textContent = "";
  answerEl.className = "";
  guardianAnswerKind = "";
}

async function guardianDoReportAction() {
  const tab = await currentTab();
  let url = null;
  try {
    url = new URL((tab && tab.url) || "");
  } catch (e) {
    url = null;
  }
  // Only real web pages can be reported (not chrome://, the new-tab page,
  // extension pages, etc.). Tell the person instead of doing nothing.
  if (!url || !/^https?:$/.test(url.protocol)) {
    reportBtn.hidden = true;
    reportDone.textContent = guardianT("popup_report_none");
    reportDone.hidden = false;
    guardianFocus(reportDone);
    return;
  }
  const host = url.hostname;
  const tabId = tab && tab.id;

  // Each state's button undoes exactly how that state was reached. Every
  // action checks the worker's answer: one that was refused or never answered
  // throws, and the click handler above shows "That did not work".
  if (siteState === "quiet" || siteState === "soft") {
    // The url goes too: on a trusted or shared host the dismissal is kept
    // under this one page, not the hostname.
    guardianRequireOk(
      await chrome.runtime.sendMessage({ type: "clearDismissals", hostname: host, url: tab.url })
    );
    reportBtn.hidden = true;
    quietNote.hidden = true;
    guardianHideSilence();
    reportDone.textContent = guardianT(guardianScopedKey("popup_quiet_undone"), { host });
    reportDone.hidden = false;
    guardianFocus(reportDone);
    return;
  }

  if (siteState === "reported") {
    // withdrawReport, not reportMistake: recording a dismissal here left the
    // site quieter than one that was never reported at all. The url goes too,
    // so a page-only report on a trusted site is the one taken back, and the
    // tabId so the worker can clear this tab's red flag.
    guardianRequireOk(
      await chrome.runtime.sendMessage({
        type: "withdrawReport", hostname: host, url: tab.url, tabId
      })
    );
    guardianDropFlaggedAnswer();
    reportBtn.hidden = true;
    quietNote.hidden = true;
    reportDone.textContent = guardianT(guardianScopedKey("popup_undo_done"), { host });
    reportDone.hidden = false;
    guardianFocus(reportDone);
    return;
  }

  // The button is hidden on these pages; this catches a press that landed
  // before the site state arrived. Nothing is sent: on Gmail "this page" is
  // the whole mailbox, and a Safe Browsing report would name Gmail itself.
  if (guardianNoPageToReport(url)) {
    reportBtn.hidden = true;
    // Always say what happened. The button the person pressed has just
    // disappeared; with no message, and focus dropped to nothing, it looks
    // as if the popup broke.
    reportDone.textContent = guardianIsGmail(host)
      ? guardianT("popup_report_gmail")
      : guardianT("popup_report_homepage", { host });
    reportDone.hidden = false;
    guardianFocus(reportDone);
    return;
  }

  const resp = guardianRequireOk(
    await chrome.runtime.sendMessage({ type: "reportScam", hostname: host, url: tab.url })
  );
  reportBtn.hidden = true;
  quietNote.hidden = true;
  guardianHideSilence(); // a site just reported is not one to stop warning about
  reportDone.textContent = "";
  // On a big trusted site the worker keeps the report to this one page, and
  // the thank-you must say so: "Guardian will warn you about docs.google.com"
  // would promise something it is deliberately not doing.
  const line1 = document.createElement("div");
  line1.textContent = guardianT(
    resp.scope === "page" ? "popup_report_done_page" : "popup_report_done",
    { host }
  );
  reportDone.appendChild(line1);
  reportDone.hidden = false;
  // Never a Safe Browsing link for Gmail: the address it would send is the
  // person's own mailbox, not the scam.
  if (guardianIsGmail(host)) {
    guardianFocus(reportDone);
    return;
  }
  const line2 = document.createElement("div");
  line2.className = "report-google";
  const link = document.createElement("a");
  // Only the address of the page itself: no query and no fragment. Those can
  // carry the person's email address, a reset token or a session id, and
  // Google needs none of that to look at a phishing page.
  link.href = GUARDIAN_GOOGLE_REPORT + encodeURIComponent(url.origin + url.pathname);
  link.target = "_blank";
  link.rel = "noopener noreferrer";
  link.textContent = guardianT("popup_report_google");
  line2.appendChild(link);
  // Say exactly what leaves the computer BEFORE the click. Everything else
  // Guardian does stays here, and this is the one exception.
  const line3 = document.createElement("div");
  line3.className = "report-preview";
  line3.textContent = guardianT("popup_report_google_sends", {
    url: guardianShortAddress(url)
  });
  reportDone.appendChild(line2);
  reportDone.appendChild(line3);
  // The thank-you, not the Google link: Enter on a focused link would send
  // the address off the computer, and that has to be a deliberate choice.
  guardianFocus(reportDone);
}

const GUARDIAN_GOOGLE_REPORT =
  "https://safebrowsing.google.com/safebrowsing/report_phish/?url=";

// A worker reply that is missing or not ok is a failure, not a success.
function guardianRequireOk(resp) {
  if (!resp || resp.ok !== true) {
    throw new Error((resp && resp.reason) || "no answer from Guardian");
  }
  return resp;
}

// The address as the person would recognise it: host (with any port) and
// path, cut to about 60 characters so a long path cannot push the rest of the
// popup away. u.host, not u.hostname: the link sends url.origin, which keeps
// the port, and this line promises to show exactly what Google receives.
function guardianShortAddress(u) {
  const s = u.host + u.pathname;
  return s.length > 60 ? s.slice(0, 59) + "…" : s;
}

// ---------------------------------------------------------------------------
// Fake download-button shield: an off switch, plus a visible count of the
// times the person pressed "This was the real download". The project's
// headline claim is a measured false-positive rate, so a new feature that can
// modify a page must not ship without a way to see when it gets it wrong.
// ---------------------------------------------------------------------------

const adShieldToggle = document.getElementById("adshield-toggle");
const adShieldNote = document.getElementById("adshield-note");

async function renderAdShield() {
  const { guardianAdShield, mistakes } = await chrome.storage.local.get([
    "guardianAdShield",
    "mistakes"
  ]);
  adShieldToggle.checked = guardianAdShield !== false;
  const wrong = (mistakes || []).filter((m) => m && m.source === "download-ad").length;
  adShieldNote.textContent = !wrong
    ? ""
    : wrong === 1
      ? guardianT("popup_adshield_note_one")
      : guardianT("popup_adshield_note", { n: wrong });
}

adShieldToggle.addEventListener("change", async () => {
  try {
    await chrome.storage.local.set({ guardianAdShield: adShieldToggle.checked });
  } catch (e) {
    // the setting did not save: put the tick back so it does not claim a
    // change that never happened
    adShieldToggle.checked = !adShieldToggle.checked;
    adShieldNote.textContent = guardianT("popup_failed");
    return;
  }
  // Make switching it OFF retroactive. Without this, buttons already covered
  // on the open page stay covered until a reload, so the switch looks broken.
  if (!adShieldToggle.checked) {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tab && tab.id !== undefined) {
        await chrome.tabs.sendMessage(tab.id, { type: "guardianAdUndo" });
      }
    } catch (e) {
      // no content script on this tab: nothing to undo
    }
  }
});

// ---------------------------------------------------------------------------
// ONE action at the bottom of the popup, matching what is actually true of the
// site you are on. There used to be two buttons that did the same job from the
// person's point of view ("I was wrong, this IS a scam" and "Warn me on this
// website again"), and no way at all to withdraw a report, because the only
// "This is not a scam" lived on the page warning - which is hidden precisely
// when you need it, since the warning is what was dismissed.
//
// Four states, one action button each:
//   reported by you  -> "This is not a scam after all"  (withdraws the report)
//   softened by you  -> "Warn me on this website again" (clears the dismissal)
//   silenced by you  -> "Warn me on this website again" (clears the dismissal)
//   none of these    -> "Report this page as a scam"
//
// The softened state alone also has a second, smaller control: "Stop the
// reminders on this website". It does something different from the main
// button (it goes further, not back), it asks before acting, and it lives
// here because a web page cannot press a button inside the popup. Going fully
// quiet used to be offered on the page's own reminder strip, where a scam
// page's script could click it and switch Guardian off for good without the
// person touching anything.
//
// The same smaller control has one more use: on a page Guardian is warning
// about right now, "This website is not a scam". That is the lasting version
// of the button on the warning itself, which now only closes the warning: the
// external review asked that a decision about how Guardian treats a site
// from now on be made here, where the site is named and no page can reach,
// not inside the page the scam controls. It asks before acting, and it is
// offered only where it would change the warning (the page's own finding,
// not a listed page, not a page asking for a password).
// ---------------------------------------------------------------------------

const quietNote = document.getElementById("quiet-note");
const silenceBtn = document.getElementById("silence-btn");
const silenceConfirm = document.getElementById("silence-confirm");
const silenceText = document.getElementById("silence-confirm-text");
const silenceYes = document.getElementById("silence-yes");
const silenceNo = document.getElementById("silence-no");
let siteState = "none";   // "reported" | "soft" | "quiet" | "none"
let siteScope = "site";   // "page" | "site"
// What the smaller control does when pressed: "silence" (stop the reminders,
// in the softened state) or "soften" ("This website is not a scam", on a page
// Guardian is warning about).
let guardianDecision = "silence";
// Known once the worker has answered about this site (renderQuiet), and about
// this tab (renderTabFlag); the "not a scam" offer needs both.
let guardianSiteKnown = false;
let guardianNoPageHere = false;
let guardianTabSoftenable = false;
// The address this popup described. A decision is sent for it, not for
// whatever the tab shows by the time the person presses Yes: a page can move
// the tab on while the popup is open, and the decision used to land on the
// new page under the old page's name.
let guardianRenderedUrl = "";

// On a website many people share, or a big trusted one, every decision in this
// popup covers one page. The wording has to say so: "Guardian will not warn you
// on pastebin.com" told the person a whole shared site was now unwatched when
// only the paste in front of them was.
function guardianScopedKey(key) {
  return siteScope === "page" ? key + "_page" : key;
}
let siteHost = "";

// Ask the worker, which owns the rules for what counts as reported or quiet
// (page-only reports on trusted sites, dismissal counts, the old allowlist).
// Reading storage here meant a second copy of those rules that could drift
// from the real ones. Never throws: no answer means "none", which only ever
// offers the ordinary Report button.
async function guardianSiteState(url) {
  const none = { state: "none", scope: "site", host: "" };
  if (!url) return none;
  try {
    const r = await chrome.runtime.sendMessage({ type: "siteState", url });
    const states = ["reported", "soft", "quiet", "none"];
    if (!r || !states.includes(r.state)) return none;
    return {
      state: r.state,
      scope: r.scope === "page" ? "page" : "site",
      host: typeof r.host === "string" ? r.host : "",
      oldReport: r.oldReport === true
    };
  } catch (e) {
    return none;
  }
}

function guardianRenderedProtocol() {
  try {
    return new URL(guardianRenderedUrl).protocol;
  } catch (e) {
    return "";
  }
}

function guardianHideSilence() {
  silenceBtn.hidden = true;
  silenceConfirm.hidden = true;
}

// Offer "This website is not a scam" on a page Guardian is warning about,
// once both answers are in, and only where it would change the warning: the
// page's own finding (softenable), nothing already decided about this site,
// and a page that can be named on its own (not a trusted homepage, not Gmail).
function guardianOfferNotScam() {
  if (!guardianSiteKnown || !guardianTabFlagged || !guardianTabSoftenable) return;
  if (siteState !== "none" || guardianNoPageHere || guardianFlagWithdrawn) return;
  // A local file has no site to name, and the worker would refuse it.
  if (!siteHost || !/^https?:$/.test(guardianRenderedProtocol())) return;
  if (!silenceConfirm.hidden) return; // the person is already answering it
  guardianDecision = "soften";
  silenceBtn.textContent = guardianT(guardianScopedKey("popup_notscam"));
  silenceBtn.hidden = false;
}

// Bumped when the person's own action (Report, undo, silence) has changed what
// the worker would say. A site-state answer that was already on its way - say
// the worker was waking up when the person pressed Report - describes the
// site before that action: rendering it brought back "Stop the reminders" on a
// site the person had just reported.
let guardianActionCount = 0;

// Whether this tab is showing Guardian's full warning right now (the worker's
// flag, as renderTabFlag reads it).
let guardianTabFlagged = false;

// On a site the person softened or silenced, the page only shows the full
// warning when it asks for a password - those are never softened. The popup
// used to promise a small reminder there and offer to stop warnings, then say
// "Done. Guardian will not warn you" while the full warning stayed up.
function guardianApplyConclusive() {
  if (!guardianTabFlagged || (siteState !== "soft" && siteState !== "quiet")) return;
  guardianHideSilence();
  quietNote.textContent = guardianT("popup_conclusive_here");
  quietNote.hidden = false;
}

async function renderQuiet() {
  const actionsBefore = guardianActionCount;
  quietNote.hidden = true;
  guardianHideSilence();
  const tab = await currentTab();
  let url = null;
  try {
    url = new URL((tab && tab.url) || "");
    siteHost = url.hostname.toLowerCase();
  } catch (e) {
    url = null;
    siteHost = "";
  }
  const st = await guardianSiteState(url ? url.href : "");
  if (guardianActionCount !== actionsBefore) return renderQuiet();
  siteState = st.state;
  siteScope = st.scope;
  // The homepage of a trusted or shared host, or any Gmail view: no single
  // page here can be reported, remembered or silenced (see page-key.js).
  const noPage = guardianNoPageToReport(url);
  guardianNoPageHere = noPage;
  guardianSiteKnown = true;
  guardianRenderedUrl = url ? url.href : "";

  if (siteState === "reported") {
    quietNote.textContent = guardianT(
      siteScope === "page" ? "popup_reported_here_page" : "popup_reported_here",
      { host: siteHost }
    );
    quietNote.hidden = false;
    reportBtn.textContent = guardianT("popup_report_undo");
  } else if (siteState === "soft" || siteState === "quiet") {
    quietNote.textContent = guardianT(
      guardianScopedKey(siteState === "soft" ? "popup_soft_here" : "popup_quiet_here"),
      { host: siteHost }
    );
    quietNote.hidden = false;
    // Undo the dismissal, which is how this state was reached. Reporting it as
    // a scam is a different, stronger action, and it is what the button offers
    // once this site is back to normal.
    reportBtn.textContent = guardianT(guardianScopedKey("popup_quiet_undo"));
    guardianDecision = "silence";
    silenceBtn.textContent = guardianT(guardianScopedKey("popup_silence"));
    // The worker refuses to silence a page that has no page key, so offering
    // it there would only end in "That did not work".
    if (siteState === "soft" && !noPage) silenceBtn.hidden = false;
    guardianApplyConclusive();
  } else {
    reportBtn.textContent = guardianT("popup_report");
    // A report of this whole site saved by an older Guardian, which is no
    // longer honoured on a trusted or shared site: say so instead of acting
    // as if nothing had ever been reported.
    if (st.oldReport) {
      quietNote.textContent =
        guardianT("popup_old_report", { host: siteHost }) +
        (noPage ? "" : " " + guardianT("popup_old_report_again"));
      quietNote.hidden = false;
    }
  }

  // The homepage of a trusted or shared site can never be reported: that
  // would put a scam warning on all of Google, or on every paste on
  // pastebin.com. Gmail keeps every view after the "#", so "this page" there
  // is the whole mailbox: reporting the scam email being read used to mark
  // the person's own inbox as a scam and send Gmail's address to Google.
  // Offering the button anyway would only lead to "That did not work".
  if (noPage) {
    reportBtn.hidden = true;
    // Gmail has its own button for exactly this; point to it - once. A press
    // that landed before this ran has already shown the same sentence below.
    const gmailHint = guardianT("popup_report_gmail");
    if (guardianIsGmail(siteHost) && !(!reportDone.hidden && reportDone.textContent === gmailHint)) {
      quietNote.textContent = gmailHint;
      quietNote.hidden = false;
    }
  }
  guardianOfferNotScam();
}

silenceBtn.addEventListener("click", () => {
  silenceBtn.hidden = true;
  const soften = guardianDecision === "soften";
  silenceText.textContent = guardianT(
    guardianScopedKey(soften ? "popup_notscam_confirm" : "popup_silence_confirm"),
    { host: siteHost }
  );
  silenceYes.textContent = guardianT(soften ? "popup_notscam_yes" : "popup_silence_yes");
  silenceNo.textContent = guardianT(soften ? "popup_notscam_no" : "popup_silence_no");
  silenceYes.disabled = false;
  silenceNo.disabled = false;
  silenceConfirm.hidden = false;
  // Start on the safe answer, so a stray Enter keeps the reminders.
  try {
    silenceNo.focus();
  } catch (e) {
    // focus is a nicety
  }
});

silenceNo.addEventListener("click", () => {
  silenceConfirm.hidden = true;
  silenceBtn.hidden = false;
  // Back where the person started: the button they pressed to get here. The
  // confirmation that held the focus is gone.
  guardianFocus(silenceBtn);
});

silenceYes.addEventListener("click", async () => {
  const host = siteHost;
  const soften = guardianDecision === "soften";
  silenceYes.disabled = true;
  silenceNo.disabled = true;
  let stillWarned = false;
  try {
    const tab = await currentTab();
    // The page this popup named. If the tab has moved on since, nothing is
    // decided: the person said yes about the page that was on screen then.
    const now = guardianWithoutFragment((tab && tab.url) || "");
    if (guardianRenderedUrl && now !== guardianWithoutFragment(guardianRenderedUrl)) {
      throw new Error("the tab moved to another page");
    }
    // The url, because on a trusted or shared host the decision is kept to
    // this one page; the tabId, so the worker clears this tab's red flag.
    const reply = await chrome.runtime.sendMessage({
      type: soften ? "softenSite" : "silenceSite",
      hostname: host,
      url: guardianRenderedUrl || (tab && tab.url) || "",
      tabId: tab && tab.id
    });
    guardianRequireOk(reply);
    // Recorded, but the page did not step down (it now asks for a password,
    // which is never softened, or it did not answer): its full warning and
    // the red mark stay, and the popup says so instead of "a small reminder".
    stillWarned = soften && reply.stillWarned === true;
  } catch (e) {
    silenceYes.disabled = false;
    silenceNo.disabled = false;
    reportDone.textContent = guardianT("popup_failed");
    reportDone.hidden = false;
    // On the safe answer again, as when the question was first asked.
    guardianFocus(silenceNo);
    return;
  }
  guardianActionCount++;
  if (!stillWarned) guardianDropFlaggedAnswer();
  guardianHideSilence();
  // Re-read the state, so the main button becomes the undo that the message
  // below points to. The quiet note would only repeat the message, so it
  // stays hidden this once.
  await renderQuiet();
  quietNote.hidden = true;
  reportDone.textContent = stillWarned
    ? guardianT("popup_conclusive_here")
    : guardianT(
        guardianScopedKey(soften ? "popup_notscam_done" : "popup_silence_done"),
        { host }
      );
  reportDone.hidden = false;
  // The message, not the undo button below it: a stray Enter must not undo
  // what the person just confirmed.
  guardianFocus(reportDone);
});

// ---------------------------------------------------------------------------
// What Guardian already knows about this tab, shown the moment the popup
// opens. A scam page can hide or delete the warning drawn on it; the worker's
// record of that warning (and the red "!" on the toolbar icon) is out of the
// page's reach, so the popup repeats it without waiting for a button press.
// ---------------------------------------------------------------------------

let guardianPressed = false;

// The address without its "#...", the way the worker compares pages: a
// fragment never reaches the server and does not make a new page.
function guardianWithoutFragment(u) {
  return String(u || "").split("#")[0];
}

async function renderTabFlag() {
  try {
    const tab = await currentTab();
    if (!tab || tab.id === undefined) return;
    const r = await chrome.runtime.sendMessage({ type: "tabStatus", tabId: tab.id });
    if (!r || r.flagged !== true || typeof r.url !== "string") return;
    // Only for the page that was flagged: after navigating away, an old flag
    // must not follow the person to a different page. The worker itself
    // clears the flag once the flagged document is gone, so this is a second
    // guard, and it compares the way the worker does - without the fragment.
    // An exact comparison let a warned page hide this answer with one
    // location.hash = "x" while the red "!" stayed on the toolbar.
    //
    // An empty url is a flag raised by a fake-login sub-frame, whose address
    // Guardian's permissions do not reveal; it belongs to the document that
    // is still open (the worker probes for it), so it is shown.
    if (r.url !== "" && guardianWithoutFragment(r.url) !== guardianWithoutFragment(tab.url)) {
      return;
    }
    guardianTabFlagged = true;
    guardianTabSoftenable = r.softenable === true;
    guardianApplyConclusive();
    guardianOfferNotScam();
    if (guardianPressed || guardianFlagWithdrawn) return;
    const reason = String(r.reason || "").slice(0, 400) || guardianT("reason_generic");
    guardianAnswerSignals = [];
    showAnswer("flagged", { reason });
  } catch (e) {
    // worker asleep, or an older worker without tabStatus: say nothing
  }
}

// ---------------------------------------------------------------------------
// Where the scam lists stand, in one small grey line above the footer. Mostly
// for whoever helps the person with their computer: a feed that stopped
// working used to fail with nothing visible anywhere, for months.
// ---------------------------------------------------------------------------

const GUARDIAN_FEED_IDS = ["openphish", "urlhaus"];
const GUARDIAN_FEED_STATES = ["ok", "stale", "expired", "failed", "never", "needs-key"];

function guardianAge(ts, now) {
  const mins = Math.floor(Math.max(0, now - ts) / 60000);
  if (mins < 1) return guardianT("age_now");
  if (mins === 1) return guardianT("age_minute");
  if (mins < 60) return guardianT("age_minutes", { n: mins });
  const hours = Math.floor(mins / 60);
  if (hours === 1) return guardianT("age_hour");
  if (hours < 24) return guardianT("age_hours", { n: hours });
  const days = Math.floor(hours / 24);
  if (days === 1) return guardianT("age_day");
  return guardianT("age_days", { n: days });
}

// Pure: the stored status in, the line to show out.
function guardianFeedStatusText(status, now) {
  const feeds = [];
  // Only the ids this version writes. A status saved by an older version is
  // keyed by feed URL instead; it is simply not recognised, never a crash.
  if (status && typeof status === "object") {
    for (const id of GUARDIAN_FEED_IDS) {
      const e = status[id];
      if (!e || typeof e !== "object" || !GUARDIAN_FEED_STATES.includes(e.state)) continue;
      let at = Number(e.lastSuccess) || 0;
      if (!at && e.state === "ok") at = Number(e.checkedAt) || now;
      feeds.push({ id, state: e.state, at });
    }
  }
  const none = guardianT("feeds_none");
  if (!feeds.length) return none;
  const age = (ts) => guardianAge(ts, now);
  const name = (f) => guardianT("feed_name_" + f.id);

  // ok and stale both mean the list is still in use.
  const usable = feeds.filter((f) => f.state === "ok" || f.state === "stale");

  // Nothing usable. Say so plainly whenever a list has actually broken (or
  // was never set up): "have not downloaded yet" or an old date made a dead
  // or expired list look like one that is merely slow to start.
  if (!usable.length) {
    if (feeds.some((f) => ["failed", "expired", "needs-key"].includes(f.state))) {
      return guardianT("feeds_down");
    }
    // Only lists that have not run yet. If one ever downloaded, say when.
    const ever = Math.max(0, ...feeds.map((f) => f.at));
    return ever > 0 ? guardianT("feeds_stale", { age: age(ever) }) : none;
  }

  // A list waiting for its key is a setup step, not a breakdown - but only
  // while every other list is working. The setup wording used to win over
  // everything, so a stale or failing phishing list in a keyless build was
  // reported by its date alone, as if it were fine.
  const keyless = feeds.find((f) => f.state === "needs-key");
  const broken = feeds.filter(
    (f) => f.state !== "ok" && f.state !== "stale" && f.state !== "needs-key"
  );
  if (keyless && !broken.length) {
    if (usable.every((f) => f.state === "ok")) {
      return guardianT("feeds_setup", {
        name: name(keyless),
        age: age(Math.min(...usable.map((f) => f.at)))
      });
    }
    // A working list that has started failing is not hidden behind the
    // setup step: it reads exactly as it would without the keyless list.
    const staleOnes = usable.filter((f) => f.state === "stale");
    return guardianT("feeds_stale", { age: age(Math.max(...staleOnes.map((f) => f.at))) });
  }

  if (broken.length) {
    const newest = Math.max(...usable.map((f) => f.at));
    return guardianT("feeds_partial", { name: name(broken[0]), age: age(newest) });
  }
  if (usable.every((f) => f.state === "ok")) {
    // The OLDER success: "updated just now" has to be true of every list.
    return guardianT("feeds_ok", { age: age(Math.min(...usable.map((f) => f.at))) });
  }
  // Any list failing right now shows as stale, dated by the failing one,
  // so a refresh that has started failing is visible from the first day.
  const stale = usable.filter((f) => f.state === "stale");
  return guardianT("feeds_stale", { age: age(Math.max(...stale.map((f) => f.at))) });
}

async function renderFeedStatus() {
  const el = document.getElementById("feed-status");
  let text;
  try {
    const { blocklistStatus } = await chrome.storage.local.get("blocklistStatus");
    text = guardianFeedStatusText(blocklistStatus, Date.now());
  } catch (e) {
    text = guardianT("feeds_none");
  }
  el.textContent = text;
  el.hidden = false;
}

localizeStatic();
renderStats();
renderAdShield();
renderQuiet();
renderTabFlag();
renderFeedStatus();
