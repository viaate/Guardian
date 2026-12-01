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
  return u.origin.toLowerCase() + path + u.search;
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
