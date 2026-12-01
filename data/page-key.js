// The one exact page that a report, a feed entry or a dismissal names, on a
// website that hosts many unrelated people.
//
// Loaded by the service worker, the page scanner and the popup, so that all
// three agree. They used not to, and the disagreement was a bug of its own:
// the worker kept reports on a shared host to one page, while the page scanner
// applied a dismissal to the whole host, so one "This is not a scam" on
// storage.googleapis.com quieted the warning for every other bucket on it.

// Websites whose real content lives after the "#". The fragment never reaches
// the server and is dropped from a page key, so on these a page key would name
// the entire app. Reporting the scam email you are reading in Gmail produced
// the key https://mail.google.com/mail/u/0 - every view of the mailbox - and
// Guardian then called the person's own inbox a scam.
const GUARDIAN_FRAGMENT_APP_HOSTS = ["mail.google.com"];

// Lowercased origin + path (trailing slashes trimmed) + the query exactly as
// written. Returns "" for anything that is not a web page, for a bare homepage
// (no path, no query) - a homepage can never be listed, reported or dismissed
// one page at a time, because on these hosts it IS the whole site - and for the
// fragment apps above.
//
// The host is written without the trailing dot of a fully qualified name.
// It used to be taken from u.origin, which keeps the dot, so a report on
// https://docs.google.com/forms/... did not cover the very same form opened
// as https://docs.google.com./forms/... - while the trust check, which drops
// the dot, still treated that address as Google and scanned nothing there.
function guardianPageKey(href) {
  let u;
  try {
    u = new URL(href);
  } catch (e) {
    return "";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return "";
  // "mail.google.com." is mail.google.com: the trailing dot of a fully
  // qualified name must not take a page out of these rules.
  const host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (GUARDIAN_FRAGMENT_APP_HOSTS.some((h) => host === h || host.endsWith("." + h))) {
    return "";
  }
  const path = u.pathname.replace(/\/+$/, "");
  if (!path && !u.search) return "";
  return u.protocol + "//" + host + (u.port ? ":" + u.port : "") + path + u.search;
}

// Query parameters that never say WHICH page an address is: share and campaign
// tags added to links (Google adds ?usp=sf_link to every shared form link),
// pre-filled answers on a Google Form, and the credentials of a signed storage
// link. Kept deliberately short. A parameter that might name the page stays:
// on forms.office.com/Pages/ResponsePage.aspx?id=... or google.com/url?q=...
// the query is the only thing that does, and dropping it turned one reported
// Microsoft Form into a report of every Microsoft Form.
//
// The last group are names that carry the VISITOR'S own email address, which
// a phishing link often pre-fills: personal, and never what names the page.
// Only by name. A first version dropped any parameter whose value looked like
// an email address, and on paypal.com/donate?business=<charity's address>,
// a Google Calendar ?cid= or a Teams ?users= link that address IS the page:
// one report of a fake donation page covered every PayPal donate page.
const GUARDIAN_NOISE_PARAMS =
  /^(usp|utm_[a-z0-9_]*|fbclid|gclid|dclid|msclkid|mc_cid|mc_eid|igshid|_ga|entry\.[a-z0-9_.]+|x-goog-[a-z0-9-]+|x-amz-[a-z0-9-]+|email|e-mail|emailaddress|email_address|user_email|useremail|login_hint)$/i;

// The page key without those parameters. Everything else in the query is kept,
// in its order. A homepage whose query is nothing but those parameters keeps
// its full key, as before this rule existed: it can still be reported and
// matched exactly, and an entry an earlier version stored for it still counts.
//
// The person's own decisions (reports, and "not a scam" from the popup) are
// stored under this key, so a victim's address or a signed-link token is not
// kept on the computer, and the same page reached with a share tag added is
// still the same page.
function guardianPageKeyCore(href) {
  const key = guardianPageKey(href);
  const q = key.indexOf("?");
  if (q < 0) return key;
  const base = key.slice(0, q);
  const decode = (x) => {
    try {
      return decodeURIComponent(x.replace(/\+/g, " "));
    } catch (e) {
      return x;
    }
  };
  const kept = key
    .slice(q + 1)
    .split("&")
    .filter((pair) => {
      if (!pair) return false;
      const eq = pair.indexOf("=");
      const name = decode(eq < 0 ? pair : pair.slice(0, eq));
      return !GUARDIAN_NOISE_PARAMS.test(name);
    });
  if (kept.length) return base + "?" + kept.join("&");
  // Only noise after a bare homepage: without it the key would be the whole
  // site, so the full key stays.
  const path = base.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "");
  return path ? base : key;
}

// Every stored form that names this page: its full key, and its core key when
// that differs. A stored entry covers this address if it equals either one,
// so an entry stored without the noise above (a report, or a feed listing)
// also covers the same page reached with a share tag, a pre-filled email or a
// different signature added, and nothing else.
function guardianPageKeysFor(href) {
  const key = guardianPageKey(href);
  if (!key) return [];
  const core = guardianPageKeyCore(href);
  return core && core !== key ? [key, core] : [key];
}

// Must a verdict about one page on this host stay about that one page? True for
// trusted hosts (the allowlist) and for shared hosts (GUARDIAN_PATH_MATCH_HOSTS
// in data/ad-networks.js, which has to be loaded first). Each context passes
// its own allowlist check, because the worker and the page scripts each have
// their own copy of it.
function guardianPageScopedHost(host, isAllowlisted) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!h) return false;
  if (typeof isAllowlisted === "function" && isAllowlisted(h)) return true;
  return (
    typeof GUARDIAN_PATH_MATCH_HOSTS !== "undefined" &&
    typeof guardianHostOnList === "function" &&
    guardianHostOnList(h, GUARDIAN_PATH_MATCH_HOSTS)
  );
}
