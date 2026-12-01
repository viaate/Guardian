// Runs only on mail.google.com. Watches for opened emails and scores each
// one with the shared engine, plus email-specific link analysis. Gmail
// renders an opened message body in a div with class "a3s"; the subject is
// the h2.hP element; the sender address is on span.gD's email attribute.

(() => {
  const SCANNED_ATTR = "data-guardian-scanned";
  const FLAGGED_ATTR = "data-guardian-flagged";

  // What each message body looked like when it was judged, so a body Gmail
  // later swaps out is judged again. Kept HERE, in the content script's own
  // memory, and never in the page: the old fingerprint was the first 120
  // characters of the email, written into an attribute on Gmail's DOM where
  // Gmail's own scripts, any other extension and any saved copy of the page
  // could read it. The attribute is now only a "seen" marker, always "1".
  // A WeakMap lets Gmail throw old message elements away without this
  // holding on to them.
  const fingerprints = new WeakMap();

  // Message body -> the inline warning Guardian drew above it. In this
  // isolated world, where neither Gmail nor the email can reach it.
  const warnings = new WeakMap();

  // Length plus a 32-bit FNV-1a hash of the whole text. It cannot be turned
  // back into the text, and it changes when any part of the body does - the
  // old 120-character prefix missed a change further down a long message.
  function fingerprintOf(text) {
    let h = 0x811c9dc5;
    for (let i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    return text.length + ":" + (h >>> 0).toString(16);
  }

  function currentSubject() {
    const el = document.querySelector("h2.hP");
    return el ? el.textContent : "";
  }

  // The sender's organisation. Uses the ccTLD-aware table from detector.js:
  // taking the last two labels treats every .co.uk address as the same
  // organisation, so a message from a look-alike .co.uk domain read as coming
  // from the real company's domain.
  function registrable(hostname) {
    const host = (hostname || "").toLowerCase();
    if (!host) return "";
    if (typeof guardianSamePartyLabel === "function") {
      const label = guardianSamePartyLabel(host);
      const parts = host.split(".").filter(Boolean);
      const i = parts.lastIndexOf(label);
      if (i !== -1) return parts.slice(i).join(".");
    }
    return host.split(".").slice(-2).join(".");
  }

  function findSender(bodyEl) {
    const message = bodyEl.closest("div.gs") || document;
    const el = message.querySelector("span.gD[email]");
    return {
      email: el ? el.getAttribute("email") || "" : "",
      name: el ? el.getAttribute("name") || el.textContent || "" : ""
    };
  }

  function senderDomainOf(senderEmail) {
    const at = senderEmail.lastIndexOf("@");
    return at === -1 ? "" : registrable(senderEmail.slice(at + 1));
  }

  function collectLinkHosts(bodyEl) {
    const hosts = new Set();
    for (const a of bodyEl.querySelectorAll('a[href^="http"]')) {
      try {
        hosts.add(new URL(a.href).hostname.toLowerCase());
      } catch {}
      if (hosts.size >= 50) break;
    }
    return [...hosts];
  }

  function collectLinkUrls(bodyEl) {
    const urls = new Set();
    for (const a of bodyEl.querySelectorAll('a[href^="http"]')) {
      urls.add(a.href);
      if (urls.size >= 50) break;
    }
    return [...urls];
  }

  // Reply-To only appears in Gmail's DOM when the message shows it (the
  // details caret expanded, or a forwarded message that quotes headers).
  // Best-effort: pull "reply-to: name <addr>" or "reply-to: addr" from the
  // visible message text. When absent we simply skip this signal.
  function findReplyTo(bodyEl) {
    const scope = bodyEl.closest("div.gs") || bodyEl;
    const txt = (scope.innerText || "").slice(0, 8000);
    const m = txt.match(/reply[\s-]?to:\s*[^<\n]*<?\s*([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i);
    return m ? m[1] : "";
  }

  // A credential-bait hostname that does not belong to the sender. The
  // sender-domain comparison is the false-positive guard: a real company
  // emailing about your password links to its own domain.
  const BAIT_RE = /(login|log-in|signin|sign-in|secure|verif|password|passwd|webmail)/;

  function findSuspiciousLinkHost(linkHosts, senderDomain) {
    for (const host of linkHosts) {
      if (guardianIsAllowlisted(host)) continue;
      if (senderDomain && registrable(host) === senderDomain) continue;
      if (BAIT_RE.test(host)) return host;
    }
    return null;
  }

  // Draw the warning above this email unless Guardian's own is already there.
  //
  // "Is my warning already here?" is answered from the element Guardian
  // drew, held in this script's own memory - never by searching Gmail's
  // page for the class name. That search covered the email body itself, so
  // a scam email whose HTML carried <div class="guardian-banner"></div> was
  // marked flagged and got no warning at all. The same planted-decoy hole
  // was closed in page-scan.js in 1.2.0.
  //
  // Not after the person closed it, and at most GUARDIAN_EMAIL_RESTORES times
  // per email: Gmail redraws a conversation often, and a fight over the same
  // spot could freeze the tab.
  const GUARDIAN_EMAIL_RESTORES = 10;
  const restores = new WeakMap();
  // Emails Guardian has warned about, so a sweep can notice a warning that
  // was removed on its own (that changes nothing inside the email, so the
  // change watch below never sees it). Dropped once the email leaves the page.
  const warned = new Set();
  function drawEmailWarning(bodyEl, reason) {
    const mine = warnings.get(bodyEl);
    if (mine && (mine.isConnected || mine.__guardianDismissed)) return;
    if (!bodyEl.parentElement) return;
    if (mine) {
      const n = restores.get(bodyEl) || 0;
      if (n >= GUARDIAN_EMAIL_RESTORES) return;
      restores.set(bodyEl, n + 1);
      if (mine.__guardianRelease) mine.__guardianRelease();
    }
    const banner = guardianBuildBanner(reason, "inline", { source: "email" });
    banner.__guardianReason = reason;
    bodyEl.parentElement.insertBefore(banner, bodyEl);
    warnings.set(bodyEl, banner);
    warned.add(bodyEl);
  }

  function flagEmail(bodyEl, senderDomain, reason) {
    // Warning first: it must never depend on the background worker. Drawn
    // again when it has gone missing, even for an email already logged: the
    // "already flagged" mark on Gmail's element used to be checked first, so
    // a warning that Gmail (or anything else) removed never came back, even
    // when a fresh scan of the same email found it was still a scam.
    drawEmailWarning(bodyEl, reason);

    // Logged once per email.
    if (bodyEl.getAttribute(FLAGGED_ATTR)) return;
    bodyEl.setAttribute(FLAGGED_ATTR, "1");

    // The history entry names where the email came from, never what it said.
    // It used to keep the subject line, and subjects carry private things -
    // a diagnosis, a bank, a grandchild's name - in a log that sits on the
    // computer long after the email itself has been deleted. The sender's
    // domain is enough to recognise the entry later.
    guardianSafeSend({
      type: "scamDetected",
      source: "email",
      label: senderDomain ? "email from " + senderDomain : "email",
      reason
    });
  }

  function scanEmailBody(bodyEl) {
    const text = (bodyEl.innerText || "").slice(0, 20000);
    // Do NOT mark it scanned yet. Gmail renders an empty shell first and fills
    // it in a moment later; marking on the way past meant the placeholder was
    // "scanned" and the real message that arrived after it never was.
    if (text.trim().length < 40) return;

    // Fingerprint the text that was actually judged. If Gmail later replaces
    // the body - a quoted thread expanding, a different message in the same
    // container - the content changes and it is scanned again, instead of
    // being skipped forever because the element was seen once. (This used to
    // return early whenever the attribute was present, so the comparison
    // below never ran and a changed body was in fact never looked at again.)
    const fingerprint = fingerprintOf(text);
    if (fingerprints.get(bodyEl) === fingerprint) {
      // Same email as last time. If Guardian warned about it and the warning
      // has since been removed (not closed by the person), put it back.
      const mine = warnings.get(bodyEl);
      if (mine && mine.__guardianReason) drawEmailWarning(bodyEl, mine.__guardianReason);
      return;
    }
    fingerprints.set(bodyEl, fingerprint);
    bodyEl.setAttribute(SCANNED_ATTR, "1");

    const subject = currentSubject();
    const sender = findSender(bodyEl);
    const senderDomain = senderDomainOf(sender.email);
    const linkHosts = collectLinkHosts(bodyEl);
    const linkUrls = collectLinkUrls(bodyEl);

    // Link check 1: any link already reported as phishing/malware? Checked
    // as full URLs so a bad shortener link matches without blocking the
    // whole shortener. Runs in the background worker against the local feed.
    if (linkUrls.length) {
      guardianSafeSend({ type: "checkHosts", urls: linkUrls }, (resp) => {
        if (resp && resp.blockedHost) {
          flagEmail(
            bodyEl,
            senderDomain,
            guardianT("reason_reported_email_link", { host: resp.blockedHost })
          );
        }
      });
    }

    // Link check 2, sender spoofing, reply-to mismatch, and phrase scoring
    // in the shared engine.
    const result = guardianAnalyze({
      title: subject,
      text,
      hostname: "",
      hasPasswordField: false,
      hasEmailInput: false,
      suspiciousLinkHost: findSuspiciousLinkHost(linkHosts, senderDomain),
      spoofedBrand: guardianFindSpoofedBrand(sender.name, sender.email),
      senderEmail: sender.email,
      replyToDomain: guardianReplyToMismatch(sender.email, findReplyTo(bodyEl)),
      isEmail: true
    });

    if (result.isScam) flagEmail(bodyEl, senderDomain, result.reason);
  }

  // Bodies already scanned whose contents have since changed. Only these are
  // read again: re-reading every open message on every Gmail mutation would
  // force a layout per message, many times a second.
  const changed = new Set();

  function sweep() {
    document
      .querySelectorAll("div.a3s:not([" + SCANNED_ATTR + "])")
      .forEach(scanEmailBody);
    // A changed body is re-judged only if its fingerprint really moved;
    // scanEmailBody compares it and returns at once when it has not.
    for (const el of changed) if (el.isConnected) scanEmailBody(el);
    changed.clear();
    // Warnings removed without the person closing them: put back. No layout
    // is read here, only Guardian's own references.
    for (const el of warned) {
      if (!el.isConnected) {
        warned.delete(el);
        continue;
      }
      const mine = warnings.get(el);
      if (mine && mine.__guardianReason) drawEmailWarning(el, mine.__guardianReason);
    }
  }

  // Gmail is a single-page app; watch for message bodies appearing, and for
  // the contents of one already scanned being replaced.
  const observer = new MutationObserver((records) => {
    for (const r of records) {
      const node = r.target && r.target.nodeType === 1 ? r.target : r.target && r.target.parentElement;
      const body = node && node.closest && node.closest("div.a3s[" + SCANNED_ATTR + "]");
      if (body) changed.add(body);
    }
    // Cheap debounce: sweep on the next frame, coalescing mutation bursts.
    if (observer._pending) return;
    observer._pending = true;
    requestAnimationFrame(() => {
      observer._pending = false;
      sweep();
    });
  });
  observer.observe(document.body, { childList: true, subtree: true });

  sweep();
})();
