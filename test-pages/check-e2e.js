// The worker, the page and the popup together.
//
//   node test-pages/check-e2e.js
//
// Every other check tests one part against a stand-in for the others. Three
// review rounds found that the bugs lived between the parts: the worker kept a
// report to one page while the page applied a dismissal to the whole host; the
// popup asked whichever frame answered first; the worker began asking the page
// "is your warning still up?" before anything in the page answered. Each part
// passed its own tests. This runs the real files against each other, through
// a small Chrome in test-pages/lib/e2e-world.js.
const { makeBrowser, navigate, openPopup, settle } = require("./lib/e2e-world.js");

let fails = 0;
const ok = (m) => console.log("  ok   " + m);
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const check = (cond, good, wrong) => (cond ? ok(good) : bad(wrong));
const fire = async (B, tabId, info) => {
  for (const f of B.W.updated) f(tabId, info, { id: tabId });
  await settle(80);
};
const dismissBtn = (frame) => {
  const b = frame.banners()[0];
  return b && b.querySelector(".guardian-btn-secondary");
};

(async () => {
  // --- 1. a scam page, start to finish --------------------------------------
  console.log("a scam page, start to finish");
  {
    const B = makeBrowser();
    const URL1 = "https://scam-example.top/alert";
    let t = await navigate(B, 1, [{ url: URL1 }]);
    let top = t.frames[0];
    check(top.banners().length === 1 && B.badge.get(1) === "!",
      "the page is warned about and the toolbar button turns red",
      "warning " + top.banners().length + ", badge " + JSON.stringify(B.badge.get(1)));
    let p = await openPopup(B, 1);
    check(p.answer() === "flagged", "the popup opens with the warning",
      "the popup opened with " + p.answer());

    const banner = top.banners()[0];
    top.click(dismissBtn(top), false); // the page's own script "clicks"
    await settle();
    check(banner.isConnected && !B.store.guardianDismissals && B.badge.get(1) === "!",
      "a click made by the page's own script changes nothing",
      "a synthetic click dismissed the warning or recorded something");

    top.click(dismissBtn(top), true); // the person
    await settle(80);
    // The review: the button on the page only closes the warning. A lasting
    // "this site is fine" is said in the popup, and the red mark stays until
    // then (or until the person leaves the page).
    check(top.banners().length === 0 && !B.store.guardianDismissals && B.badge.get(1) === "!",
      "the person's click closes the warning, remembers nothing, and leaves the red mark",
      "after the person's click: " + JSON.stringify(B.store.guardianDismissals) + ", badge " + JSON.stringify(B.badge.get(1)));
    await fire(B, 1, { status: "complete" }); // an advert reloading in the page
    check(B.badge.get(1) === "!", "...and the mark survives the page reloading a frame",
      "the mark went at the next load after the person closed the warning");

    t = await navigate(B, 1, [{ url: URL1 }]);
    top = t.frames[0];
    check(top.banners().length === 1 && top.strips().length === 0,
      "next visit: the full warning again",
      "next visit: " + top.banners().length + " warnings, " + top.strips().length + " strips");

    // "This website is not a scam", in the popup, naming the site, after a
    // confirmation: that is the lasting decision now.
    p = await openPopup(B, 1);
    check(p.answer() === "flagged" && !p.els["silence-btn"].hidden &&
        p.els["silence-btn"].textContent === "This website is not a scam",
      "the popup on the warned page offers \"This website is not a scam\"",
      "the popup offered " + JSON.stringify(p.els["silence-btn"].hidden ? "(nothing)" : p.els["silence-btn"].textContent));
    await p.els["silence-btn"].click();
    check(p.els["silence-confirm-text"].textContent.includes("scam-example.top") &&
        p.els["silence-yes"].textContent === "Yes, I am sure",
      "...it asks first, naming the site",
      "the confirmation said " + JSON.stringify(p.els["silence-confirm-text"].textContent));
    await p.els["silence-yes"].click();
    await settle(80);
    check(JSON.stringify(B.store.guardianDismissals) === '{"scam-example.top":1}' && !B.badge.get(1),
      "...and once confirmed, the site is softened and the red mark goes",
      "after the popup's not-a-scam: " + JSON.stringify(B.store.guardianDismissals) + ", badge " + JSON.stringify(B.badge.get(1)));

    t = await navigate(B, 1, [{ url: URL1 }]);
    top = t.frames[0];
    check(top.banners().length === 0 && top.strips().length === 1,
      "next visit: the calm reminder instead of the full warning",
      "next visit: " + top.banners().length + " warnings, " + top.strips().length + " strips");

    p = await openPopup(B, 1);
    check(!p.els["silence-btn"].hidden && p.els["silence-btn"].textContent === "Stop the reminders on this website",
      "the popup offers to stop the reminders",
      "the popup does not offer to stop the reminders");
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await settle(80);
    check(B.store.guardianDismissals["scam-example.top"] === 2,
      "only the popup can silence a site", "silencing recorded " + JSON.stringify(B.store.guardianDismissals));
    t = await navigate(B, 1, [{ url: URL1 }]);
    check(t.frames[0].banners().length === 0 && t.frames[0].strips().length === 0,
      "after silencing, the site is quiet", "after silencing the site still shows something");
  }

  // --- 2. a report on a big trusted site covers one page --------------------
  console.log("a report on a trusted site covers one page");
  {
    const B = makeBrowser();
    const A = "https://docs.google.com/forms/d/e/AAA-phish/viewform";
    const N = "https://docs.google.com/forms/d/e/BBB-other/viewform";
    let t = await navigate(B, 4, [{ url: A, text: "Please enter your bank password." }]);
    let p = await openPopup(B, 4);
    await p.els["report-btn"].click();
    await settle(80);
    check(JSON.stringify(B.store.guardianUserBlocklist) === JSON.stringify([A]),
      "reporting a Google Form stores that form, not docs.google.com",
      "the report stored " + JSON.stringify(B.store.guardianUserBlocklist));
    t = await navigate(B, 4, [{ url: A, text: "Please enter your bank password." }]);
    p = await openPopup(B, 4);
    check(t.frames[0].banners().length === 1 && B.badge.get(4) === "!" && p.answer() === "flagged",
      "the reported form is warned about, and the popup agrees",
      "the reported form: " + t.frames[0].banners().length + " warnings, popup " + p.answer());
    const t2 = await navigate(B, 5, [{ url: N, text: "Please enter your bank password." }]);
    p = await openPopup(B, 5);
    check(t2.frames[0].banners().length === 0 && (await p.press()) === "ok",
      "another form on docs.google.com is left alone", "another Google Form was warned about");
    check(p.els["answer"].textContent.includes("This covers only the page you are on now"),
      "...and the green answer says it covers only this page (review, Appendix E item 1)",
      "the green answer reads " + JSON.stringify(p.els["answer"].textContent));

    // The same form reached with Google's share tag, or with the trailing
    // dot of a fully qualified name, is the same reported form.
    for (const variant of [A + "?usp=sf_link", A.replace("docs.google.com", "docs.google.com.")]) {
      const tv = await navigate(B, 9, [{ url: variant, text: "Please enter your bank password." }]);
      const pv = await openPopup(B, 9);
      check(tv.frames[0].banners().length === 1 && pv.answer() === "flagged",
        "the reported form is still warned about at " + variant.replace("https://", ""),
        variant + " slipped past the report: " + tv.frames[0].banners().length + " warnings, popup " + pv.answer());
    }

    // Closing the warning on the page leaves the report doing its job. It
    // used to soften the next visit, while the popup still said "You
    // reported this page" (review audit).
    t.frames[0].click(dismissBtn(t.frames[0]), true);
    await settle(80);
    t = await navigate(B, 4, [{ url: A, text: "Please enter your bank password." }]);
    check(!B.store.guardianDismissals && t.frames[0].banners().length === 1 && B.badge.get(4) === "!",
      "closing the warning on a reported page leaves the report in force",
      "after closing it: " + JSON.stringify(B.store.guardianDismissals) + ", " + t.frames[0].banners().length + " warnings");
  }

  // --- 3. one tenant of a shared host cannot quiet another ------------------
  console.log("one tenant of a shared host cannot quiet another");
  {
    const listed = "https://storage.googleapis.com/bucket-b/login.html";
    const B = makeBrowser({ feedCache: { openphish: { hosts: [], urls: [listed], pages: [], at: Date.now(), v: 2 } } });
    await navigate(B, 6, [{ url: "https://storage.googleapis.com/bucket-a/alert.html" }]);
    const pa = await openPopup(B, 6);
    await pa.els["silence-btn"].click();
    await pa.els["silence-yes"].click();
    await settle(80);
    check(JSON.stringify(B.store.guardianDismissals) ===
        JSON.stringify({ "https://storage.googleapis.com/bucket-a/alert.html": 1 }),
      "\"not a scam\" in the popup on a shared host is kept to that one page",
      "the popup stored " + JSON.stringify(B.store.guardianDismissals));
    const t2 = await navigate(B, 7, [{ url: listed, text: "Sign in" }]);
    const p = await openPopup(B, 7);
    check(t2.frames[0].banners().length === 1 && B.badge.get(7) === "!" && p.answer() === "flagged",
      "a listed page in another bucket still gets the full warning",
      "a dismissal in bucket-a quieted bucket-b: " + t2.frames[0].banners().length + " warnings");
  }

  // --- 3b. a trailing dot is the same trusted site ---------------------------
  // "www.irs.gov." is www.irs.gov. The page rules ignored the dot but the trust
  // check did not, so the site was scanned like a stranger's while its
  // dismissals followed the trusted-site rules - and a dismissed warning came
  // back on every visit.
  console.log("a trailing dot is the same trusted site");
  for (const url of ["https://www.irs.gov./", "https://docs.google.com./forms/d/e/X/viewform"]) {
    const B = makeBrowser();
    const t = await navigate(B, 11, [{ url }]);
    check(t.frames[0].banners().length === 0 && t.frames[0].strips().length === 0 && !B.badge.get(11),
      new URL(url).hostname + " is trusted like its undotted name",
      new URL(url).hostname + " was scanned and warned about");
  }

  // --- 4. sub-frames ---------------------------------------------------------
  console.log("sub-frames");
  {
    const B = makeBrowser();
    const t = await navigate(B, 8, [
      { url: "https://news-example.test/story", text: "Local news. The council met on Tuesday." },
      { url: "https://evil-login.top/frame", frameId: 5, password: true, ancestors: ["https://news-example.test"],
        text: "Sign in to your Microsoft account. Your computer is infected with a virus. Call Microsoft support now on 1-800-555-0142." }
    ]);
    const p = await openPopup(B, 8);
    check(t.frames[0].banners().length === 1 && B.badge.get(8) === "!" && p.answer() === "flagged",
      "a fake sign-in window in a frame warns the whole tab, and the popup says so",
      "a credential frame: " + t.frames[0].banners().length + " top warnings, popup " + p.answer());
    check(p.els["silence-btn"].hidden,
      "...and the popup does not offer \"not a scam\" for the news site around it",
      "the popup offered to soften the site around a fake sign-in frame");
  }
  {
    // Under a trusted page, which does not draw a relayed warning, the frame
    // warns inside itself. The red mark used to go at the first advert reload.
    const B = makeBrowser();
    const t = await navigate(B, 12, [
      { url: "https://www.youtube.com/watch?v=abc", text: "An ordinary video page." },
      { url: "https://evil-login.top/frame", frameId: 5, password: true, ancestors: ["https://www.youtube.com"],
        text: "Sign in to your Microsoft account. Your computer is infected with a virus. Call Microsoft support now on 1-800-555-0142." }
    ]);
    const before = B.badge.get(12);
    await fire(B, 12, { status: "loading" });
    await fire(B, 12, { status: "complete" });
    check(before === "!" && B.badge.get(12) === "!" && t.frames[1].banners().length === 1,
      "a fake sign-in frame on a trusted page keeps the red mark through a reload in the page",
      "trusted top with a credential frame: badge " + JSON.stringify(before) + " then " + JSON.stringify(B.badge.get(12)));
  }
  for (const [label, TOP, want] of [["a trusted page", "https://www.youtube.com/watch?v=abc", "ok"],
                                    ["an ordinary page", "https://news-example.test/story", "partial"]]) {
    const B = makeBrowser();
    const t = await navigate(B, 10, [
      { url: TOP, text: "An ordinary page about gardening." },
      { url: "https://widget-cdn.example/creative", frameId: 7, ancestors: [new URL(TOP).origin],
        text: "Your computer is infected with a virus. Call Microsoft support now on 1-800-555-0142." }
    ]);
    let p = await openPopup(B, 10);
    const first = await p.press();
    t.frames.reverse(); // the advert frame now answers first
    p = await openPopup(B, 10);
    const second = await p.press();
    check(first === want && second === want && t.frames.every((f) => f.banners().length === 0),
      label + " with a scareware advert frame: the popup asks the page, not the advert (" + want + ")",
      label + ": answered " + first + " then " + second);
  }

  // --- 5. the red mark on the toolbar button --------------------------------
  // The worker asks the page "is your warning still up?" before keeping it.
  console.log("the red mark on the toolbar button");
  {
    const SCAM = "https://scam-example.top/alert";
    const B = makeBrowser();
    let t = await navigate(B, 3, [{ url: SCAM }]);
    await fire(B, 3, { status: "loading" });
    await fire(B, 3, { status: "complete" });
    let p = await openPopup(B, 3);
    check(B.badge.get(3) === "!" && p.answer() === "flagged",
      "an advert reloading inside the page leaves it red",
      "an iframe load wiped the warning: badge " + JSON.stringify(B.badge.get(3)) + ", popup " + p.answer());

    const top = t.frames.find((f) => f.frameId === 0);
    const NEXT = "https://scam-example.top/thanks";
    top.ctx.location.href = NEXT; top.ctx.location.pathname = "/thanks"; t.url = NEXT;
    await fire(B, 3, { url: NEXT });
    p = await openPopup(B, 3);
    check(B.badge.get(3) === "!" && p.answer() === "flagged",
      "the page rewriting its own address keeps it red, and the popup follows",
      "a same-page address change wiped the warning: popup " + p.answer());

    t = await navigate(B, 3, [{ url: "https://news-example.test/story", text: "An ordinary page about gardening." }]);
    await fire(B, 3, { status: "complete" });
    p = await openPopup(B, 3);
    check(!B.badge.get(3) && p.answer() !== "flagged",
      "going to an ordinary page clears it", "the red mark followed the person to an ordinary page");

    const B2 = makeBrowser();
    await navigate(B2, 4, [{ url: SCAM }]);
    B2.tabs.set(4, { url: "chrome://newtab/", frames: [] });
    await fire(B2, 4, { status: "complete" });
    check(!B2.badge.get(4), "going somewhere Guardian cannot run clears it",
      "the red mark stayed on a page Guardian cannot see");
  }

  // --- 5b. an older whole-site report on a trusted site ------------------------
  // Older versions saved a report of a page on a trusted site as the whole
  // site's name. That is no longer honoured there (it would warn on every page
  // of Google), and it used to be ignored without a word (review audit).
  console.log("an older whole-site report on a trusted site");
  {
    const B = makeBrowser({ guardianUserBlocklist: ["docs.google.com"] });
    const FORM = "https://docs.google.com/forms/d/e/OLD/viewform";
    const t = await navigate(B, 23, [{ url: FORM, text: "A form about the bake sale." }]);
    const p = await openPopup(B, 23);
    const note = p.els["quiet-note"];
    check(t.frames[0].banners().length === 0 && !note.hidden &&
        note.textContent.includes("older version") && note.textContent.includes("docs.google.com") &&
        !p.els["report-btn"].hidden,
      "the popup says what happened to it, and offers to report this page",
      "old report: " + t.frames[0].banners().length + " warnings, note " +
        JSON.stringify(note.hidden ? "(hidden)" : note.textContent));
    check(note.textContent.includes("Report this page as a scam") && !/below/.test(note.textContent),
      "...pointing to the Report button by its name, not by where it is",
      "the note reads " + JSON.stringify(note.textContent));
    await navigate(B, 24, [{ url: "https://docs.google.com/", text: "Docs home." }]);
    const ph = await openPopup(B, 24);
    check(!ph.els["quiet-note"].hidden && !ph.els["quiet-note"].textContent.includes("report it again") &&
        ph.els["report-btn"].hidden,
      "...and on the homepage, where nothing can be reported, it does not ask for a report",
      "homepage note: " + JSON.stringify(ph.els["quiet-note"].textContent));
  }

  // --- 5c. "This website is not a scam" where it belongs -----------------------
  console.log("\"This website is not a scam\" where it belongs");
  {
    // A page a feed lists, with no password box: feeds have false positives
    // too, and the page honours a softening, so the popup offers it. Saying
    // yes turns the full warning into the reminder at once.
    const B = makeBrowser({ feedCache: { openphish: { hosts: ["listed-shop.top"], urls: [], pages: [], at: Date.now(), v: 2 } } });
    const LISTED = "https://listed-shop.top/catalogue";
    let t = await navigate(B, 25, [{ url: LISTED, text: "Garden tools and seeds." }]);
    let p = await openPopup(B, 25);
    check(t.frames[0].banners().length === 1 && !p.els["silence-btn"].hidden,
      "a feed-listed page with no password box: the popup offers \"This website is not a scam\"",
      "listed page: " + t.frames[0].banners().length + " warnings, offer " + !p.els["silence-btn"].hidden);
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await settle(80);
    check(t.frames[0].banners().length === 0 && t.frames[0].strips().length === 1 && !B.badge.get(25),
      "...and once confirmed, the full warning becomes the small reminder straight away",
      "after yes: " + t.frames[0].banners().length + " warnings, " + t.frames[0].strips().length + " strips");
    t = await navigate(B, 25, [{ url: LISTED, text: "Garden tools and seeds." }]);
    p = await openPopup(B, 25);
    check(t.frames[0].banners().length === 0 && t.frames[0].strips().length === 1 &&
        p.els["quiet-note"].textContent.includes("small reminder"),
      "...and on the next visit too, with the popup saying so",
      "next visit: " + t.frames[0].banners().length + " warnings, " + t.frames[0].strips().length + " strips");
  }
  {
    // The person says yes, but in the meantime the page has put up a password
    // box: it is never softened, so the full warning and the mark stay, and
    // the popup says so instead of "a small reminder".
    const B = makeBrowser();
    const t = await navigate(B, 29, [{ url: "https://scam-example.top/alert" }]);
    const p = await openPopup(B, 29);
    await p.els["silence-btn"].click();
    t.frames[0].opts.password = true;
    await p.els["silence-yes"].click();
    await settle(80);
    check(t.frames[0].banners().length === 1 && B.badge.get(29) === "!" &&
        p.els["report-done"].textContent.includes("still showing its full warning"),
      "a page that asks for a password before the yes keeps its warning, and the popup says so",
      "after a refused softening: " + t.frames[0].banners().length + " warnings, badge " +
        JSON.stringify(B.badge.get(29)) + ", popup " + JSON.stringify(p.els["report-done"].textContent));
  }
  {
    // A busy page that answers the step-down late: it has still stepped down,
    // so the mark goes when it answers, and the popup does not say the full
    // warning is still up.
    const B = makeBrowser();
    const t = await navigate(B, 30, [{ url: "https://scam-example.top/alert" }]);
    const f = t.frames[0];
    const orig = f.onMessage.slice();
    f.onMessage.length = 0;
    f.onMessage.push((m, s, resp) => {
      if (m && m.type === "guardianSoftened") {
        setTimeout(() => { for (const fn of orig) fn(m, s, resp); }, 800);
        return true;
      }
      let kept = false;
      for (const fn of orig) if (fn(m, s, resp) === true) kept = true;
      return kept;
    });
    const p = await openPopup(B, 30);
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await settle(80);
    const said = p.els["report-done"].textContent;
    await new Promise((r) => setTimeout(r, 900));
    await settle(80);
    check(f.banners().length === 0 && f.strips().length === 1 && !B.badge.get(30) && said.includes("small reminder"),
      "a page that steps down late loses its mark when it answers, and the popup said the right thing",
      "late step-down: " + f.banners().length + " warnings, " + f.strips().length + " strips, badge " +
        JSON.stringify(B.badge.get(30)) + ", popup " + JSON.stringify(said));
  }
  {
    // A password box that appears after the warning: never softened, so no offer.
    const B = makeBrowser();
    const t = await navigate(B, 26, [{ url: "https://scam-example.top/alert" }]);
    t.frames[0].opts.password = true;
    const p = await openPopup(B, 26);
    check(t.frames[0].banners().length === 1 && p.els["silence-btn"].hidden,
      "a warned page that now asks for a password: no \"not a scam\" offer",
      "the popup offered to soften a page asking for a password");
  }
  {
    // A local file: there is no site to name.
    const B = makeBrowser();
    const t = await navigate(B, 27, [{ url: "file:///C:/Users/test/alert.html" }]);
    const p = await openPopup(B, 27);
    check(t.frames[0].banners().length === 1 && p.els["silence-btn"].hidden,
      "a warned local file: no \"not a scam\" offer",
      "the popup offered to soften a local file");
  }
  {
    // On a shared host the decision is stored without a signed link's
    // credentials, and the page finds it again when it is reached with others.
    const B = makeBrowser();
    const GCS = "https://storage.googleapis.com/bucket-z/alert.html";
    await navigate(B, 28, [{ url: GCS + "?X-Goog-Signature=first&X-Goog-Date=1" }]);
    const p = await openPopup(B, 28);
    await p.els["silence-btn"].click();
    await p.els["silence-yes"].click();
    await settle(80);
    const t = await navigate(B, 28, [{ url: GCS + "?X-Goog-Signature=second&X-Goog-Date=2" }]);
    check(JSON.stringify(B.store.guardianDismissals) === JSON.stringify({ [GCS]: 1 }) &&
        t.frames[0].banners().length === 0 && t.frames[0].strips().length === 1,
      "a shared-host page softened in the popup stays softened with a different signature",
      "shared host: stored " + JSON.stringify(B.store.guardianDismissals) + ", " +
        t.frames[0].banners().length + " warnings");
  }

  // --- 6. the on-device AI cannot take a caution away --------------------------
  // The review: keep the rules' caution when the model says "safe". The
  // scanner used to let a "safe" lift the caution when the score it had been
  // asked about was low - but the answer arrives seconds later, about a page
  // that may have changed. A page that looked mild when asked, then showed its
  // real content, lost its new caution to the old "safe" and could not get one
  // back on that visit (review audit).
  console.log("the on-device AI cannot take a caution away");
  {
    const B = makeBrowser();
    const held = [];
    B.hooks.aiReply = (msg, reply) => held.push(reply);
    const t = await navigate(B, 20, [{ url: "https://news-example.test/notice", timers: true,
      text: "Urgent: your account will be closed. Verify your identity now." }]);
    const top = t.frames[0];
    const asked = held.length;
    top.body._text = "Your computer is infected. Act now.";
    top.mutate();
    await settle(80);
    const stripUp = top.strips().length === 1;
    for (const reply of held) reply({ verdict: "safe" });
    await settle(80);
    check(asked === 1 && stripUp && top.strips().length === 1 && top.banners().length === 0,
      "a late \"safe\" about the milder page leaves the caution the page earned since",
      "asked " + asked + " times, caution before " + stripUp + ", after " + top.strips().length);
  }

  // --- 7. the warning names the risk ------------------------------------------
  // The review: on a page asking for a password over plain http, the caution
  // said only "this page might not be safe".
  console.log("the warning names the risk");
  {
    const B = makeBrowser();
    B.hooks.aiReply = (msg, reply) => reply({ verdict: "safe" });
    const t = await navigate(B, 21, [{ url: "http://login-example.test/signin", password: true,
      text: "Sign in to continue." }]);
    const top = t.frames[0];
    const strip = top.strips()[0];
    const said = strip ? strip.textContent : "";
    check(said.includes("unencrypted connection") && said.includes("Close the page before entering it"),
      "a password box on a plain http page: the caution says why, and stays after the AI says safe",
      "the http password page showed " + JSON.stringify(said) + " (" + top.banners().length + " full warnings)");
  }

  console.log(fails === 0
    ? "PASS - the worker, the page and the popup agree with each other"
    : "FAIL (" + fails + ")");
  process.exit(fails === 0 ? 0 : 1);
})().catch((e) => {
  console.log("FAIL: the test itself threw: " + (e && e.stack || e));
  process.exit(1);
});
