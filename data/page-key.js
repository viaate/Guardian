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

// The page key without its query, when the path alone already names the page:
// two or more path segments (docs.google.com/forms/d/e/ID/viewform,
// sites.google.com/view/name, storage.googleapis.com/bucket/file). There, what
// follows the "?" is extra: a share tag (?usp=sf_link), a pre-filled email
// address, a signed-link token. With fewer segments the query may be what
// names the page (drive.google.com/open?id=..., google.com/url?q=...,
// mediafire.com/?k3j2h1x9q), so the full key is kept.
//
// The person's own decisions (reports, and "not a scam" from the popup) are
// stored under this key. Kept whole, a report saved the victim's pre-filled
// email address or a token on the computer, and the same page reached with any
// other query - ?usp=sf_link, which Google adds to every shared form link - was
// no longer covered by it.
function guardianPageKeyCore(href) {
  const key = guardianPageKey(href);
  const q = key.indexOf("?");
  if (q < 0) return key;
  const base = key.slice(0, q);
  const path = base.replace(/^[a-z][a-z0-9+.-]*:\/\/[^/]*/i, "");
  return path.split("/").filter(Boolean).length >= 2 ? base : key;
}

// Every stored form that names this page: its full key, and its core key when
// that differs. A stored entry covers this address if it equals either one.
// So an entry without a query (a report, or a feed listing given without one)
// also covers the same page reached with tracking or pre-filled parameters,
// while an entry that does carry a query still matches only that exact query.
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
