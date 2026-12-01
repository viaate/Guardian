# Guardian: threat model and known limitations

Written for a security reviewer. It states what Guardian defends against, what
it deliberately does not, where the trust boundaries are, and what is already
known to be weak. Please attack the last section first.

## What this is

A Chrome MV3 extension that warns non-technical older adults about scam
websites and scam emails. Everything runs locally. There is no backend, no
account, and no analytics.

## Who it protects, and from what

The user is assumed to be 65+, not technical, and inclined to trust what a
page tells them. The attacker is assumed to be a commodity phishing or
malware operator: look-alike domains, cloned sign-in pages, fake virus alerts,
fake delivery and prize notices, fake invoices with a phone number, and
deceptive download buttons on ad-funded portals.

## What it explicitly does NOT protect against

Stating these plainly matters, because a user who over-trusts the extension is
worse off than one who does not have it.

- Anything outside the browser: phone calls, text messages, romance scams,
  gift cards bought in a shop. These are the most common frauds against this
  age group and Guardian cannot see any of them.
- Malware already running on the machine.
- A targeted attacker who knows Guardian is installed. The lists are in the
  package and the rules are readable.
- Scam content inside a logged-in webmail other than Gmail.
- Most pages on a domain in `data/allowlist.js`. Their content is never
  scored, which is the deliberate price of never crying wolf on a real bank.
  Since 1.2.0 two things can still warn on a trusted domain, and both concern
  one exact page, never the whole site: a page the person reported themselves,
  and a page a threat feed lists by its full address (a phishing form hosted
  on Google Forms, say).

## Trust boundaries

- **Leaves the machine:** requests to fixed public threat-feed addresses
  every six hours: the OpenPhish list (hosted on GitHub) and, when the package
  was built with an abuse.ch key, the URLhaus export. No visited URL, page
  content, or identifier is transmitted, and blocklist checks run against the
  local copy. One optional exception, taken only by explicit click: "Also
  report it to Google" opens Google's report form with the page's address
  filled in. Since 1.2.0 that address is cut to its scheme, host and path (the
  query and fragment, where private details usually live, are removed), and
  the popup shows the exact address before anything is sent. The popup footer
  now says Guardian never sends the pages you visit "unless you choose to
  report a page to Google"; 1.1.2 made the promise without the exception.
- **Stays on the machine:** every verdict, the personal blocklist, dismissals,
  statistics, and the on-device model's input and output.
- **Untrusted input:** page DOM and text, email content, and the two threat
  feeds. Feed entries are treated as data and filtered through the allowlist
  before storage, so a poisoned feed cannot blocklist a major bank: on a
  trusted host only an entry naming one exact page (a path or a query, never
  the homepage) is kept, and it can only ever match that page.
- **Isolation:** content scripts run in Chrome's isolated world. Page script
  cannot reach Guardian's functions or storage, but it shares the DOM, so it
  can see Guardian's warning and dispatch synthetic events at it. Until 1.2.0
  that was enough to dismiss a warning and record the dismissal with no real
  click (item 12 below). Every Guardian control now ignores events that are
  not `isTrusted`, a dismissal on the page is only logged, and every decision
  that lasts (softening or silencing a site, withdrawing a report) can only be
  made in the popup, which no web page can reach.

## Permissions and why

| Permission | Why |
|---|---|
| `storage` | Blocklist copy, personal lists, statistics |
| `notifications` | Desktop notification when something is blocked |
| `alarms` | Six-hourly feed refresh |
| `activeTab` | Lets the popup read the tab the person is looking at, and only after they open Guardian |
| `scripting` | How that read happens. The popup reads the page directly first, then asks the content script only for what it alone knows (whether it already warned). 1.1.2's version of this table called the direct read a fallback; it has been the first step since 1.1. |
| `action` badge | No permission needed. A red badge on the toolbar button for a tab Guardian warned about (1.2.0) |
| host permissions | `raw.githubusercontent.com` (the OpenPhish list) and `urlhaus-api.abuse.ch` (the URLhaus export). 1.1.2 also requested `openphish.com`, which nothing used; removed in 1.2.0 |

Separately from the popup, the content scripts read every ordinary web page
automatically (that is how a warning appears without a button press) and the
open message in Gmail. Neither is sent anywhere.

Deliberately NOT requested: `tabs` (browsing history), `webRequest`,
`declarativeNetRequest`, `downloads`, `<all_urls>` host permissions.

## Detection tiers

1. **Allowlist** (628 domains, plus `.gov`/`.mil`/`.edu`). Page content is
   never scored. Only a page the person reported, or one a feed lists by its
   exact address, can warn there.
2. **Reported-scam feeds.** The OpenPhish public list (about 300 phishing
   addresses at a time) and the URLhaus malware export, refreshed six-hourly.
   Multi-tenant hosts (`raw.githubusercontent.com`, shorteners) are matched by
   full URL, never by hostname. Each feed is cached separately with the time
   it last succeeded, so one feed being down does not discard the other's
   entries. A feed that keeps failing is used for at most 14 days after its
   last success and then dropped, rather than trusted indefinitely. The popup
   shows when the lists last updated and which one is not working.

   This file's September version said a reported URLhaus key requirement "did
   not reproduce". On that day it did not. It is no longer true: since
   21 October 2026 abuse.ch serves file exports only with a free Auth-Key in
   the URL, and the old address answers `410 Gone`. Guardian 1.1.2 recorded
   that as "empty response", kept its September copy on existing installs and
   had no malware entries at all on new ones, with nothing visible to anyone.
   The external review found it. 1.2.0 uses the keyed export and records the
   real HTTP error. The key is not in the repository: `tools/package.js`
   writes it into the package from an untracked `feed-key.txt`. Without one,
   the malware list is off and the popup says it needs setting up.
3. **Heuristics.** Weighted scam phrases, brand impersonation, look-alike
   addresses, cloned sign-in pages, insecure password fields. Two thresholds:
   4 raises a calm strip, 6 a full-page warning.
4. **On-device model** (Chrome's Gemini Nano, when present). Never
   load-bearing, and deliberately not permitted to convict an individual
   download button. When it gives no answer, the popup says the full check did
   not finish instead of giving the all-clear (1.2.0).

## The design rule everything else follows

A false positive is treated as strictly worse than a miss. A warning on a real
bank teaches the user to ignore warnings, which costs more than the scam it
might have caught. Concretely: a control is only ever disabled on positive
membership in an external, auditable list, never on inference. "The destination
is a different domain" is never a reason to act.

Measured against the top 12,000 real popular domains: high-confidence
look-alike detection matched **none of them**, and the full typosquat test
matched 0.40%, none of which can raise a warning on its own.

That is a measurement on one sample, not a guarantee. It says nothing about
sites outside that list, about pages rather than domains, or about how the
rules behave a year from now as the lists drift. Treat "0" as "none in 12,000
tested", which is what it is.

`node test-pages/selftest-node.js` asserts these guarantees and exits non-zero
on regression. `node test-pages/check-refs.js` asserts every function called is
defined in the context that calls it.

## Known weaknesses: please start here

1. **Look-alike domains that redirect immediately.** Content scripts run at
   `document_idle`, so a look-alike whose only job is to bounce the visitor is
   seen at its destination, not at the address the person typed. Blocking it
   earlier was attempted and reverted: stopping the load left the browser free
   to discard the document, producing a blank page.
2. **The download-ad neutralizer modifies live pages.** It is the newest code
   and the least field-tested. It is capped at two controls per page and
   cancels all of them if a third would trigger, but it is the largest
   remaining false-positive surface.
3. **The on-device model is nondeterministic** and absent on most machines, so
   behaviour differs per user and a report may not reproduce. The review saw a
   listed phishing page get the green answer on a first visit and the red one
   on a second; the first worker reply was not captured, so the cause is
   unknown. Since 1.2.0 a check the model did not answer is shown as its own
   state ("No warning signs found", with a note that the full check did not
   finish), never as the all-clear, and a model "safe" can no longer override
   a rules score in the caution band. On the page itself a "safe" never takes
   the caution strip down: in 1.2.0 as first published it still could, when
   the score it had been asked about was low, and the answer arrives seconds
   later about a page that may have changed since. A page that looked mild
   when asked and then showed its real content lost its new caution to the
   old "safe", and could not get one back on that visit.
4. **Warnings are drawn inside the page, after it loads.** Guardian does not
   block network requests, inspect downloads, or remove anything, and the
   warning lives in a document the site controls. A page can act before it is
   judged. The external review found two concrete consequences, both fixed in
   1.2.0:
   - Guardian decided whether its warning was showing by looking for any
     element with its class name, so a page could plant one and suppress the
     real warning, or delete the warning after it appeared. It now tracks the
     element it created, puts it back if the page removes it (up to ten
     times), and sets a red badge on its toolbar button for that tab, which no
     page can touch. Opening the popup on that tab shows the warning there too.
   - Its buttons accepted synthetic clicks (item 12).
   - Found after 1.2.0 by a check of every review ask against the code:
     which of the two buttons had been pressed was decided by class name, so a
     page could swap the names on Guardian's own buttons and a real click on
     "Close this page" ran "This is not a scam" (or plant its own element with
     the dismiss class inside the warning). It is now decided by the element
     itself.

   A page can still hide the warning with its own CSS or draw over it; the
   toolbar badge is the part it cannot reach. The badge stays for as long as
   that document is the one Guardian found to be a scam: when Chrome reports
   the tab loading or its address changing, the worker asks that exact
   document, so an advert reloading or the page rewriting its own address
   keeps it, and a real navigation, or a page Guardian cannot run on, clears
   it. The person closing the warning on the page does not clear it either
   (item 12): only leaving the page, or a decision in the popup. A warning
   raised by a fake sign-in frame is asked of that frame, so the badge
   survives on a trusted page that cannot show the relayed warning itself. A page can also register its own click listener before Guardian loads
   and swallow real clicks on the warning's buttons, including "Close this
   page"; the warning stays up, but its exit is dead. That is older than 1.2.0
   and not fixed. It is a warning layer, not antivirus.

5. **No telemetry.** If Guardian breaks on a user's machine, nobody learns.
   This is a deliberate privacy trade, and it is also a real operational gap.
6. **Feed staleness.** An entry removed upstream persists locally until the
   next successful refresh, normally within six hours. If a feed keeps
   failing, its last good copy is used for up to 14 days after its last
   success and then dropped. (1.1.2 kept it indefinitely, and this item said
   six hours, which was only true while every refresh succeeded.)
7. **Never usability-tested with the target users.** Every number here is
   measured against domain lists, not people. The whole premise is that a
   75-year-old reads the warning and acts on it, and that is untested.
8. **`activeTab` plus `scripting`** lets the popup read the active page when
   the person opens Guardian and presses the button. It reads the page
   directly first; this file used to describe that as a fallback. Scoped to
   user action, but worth confirming.
9. **Content scripts run in all frames**, including third-party ad frames. A
   sub-frame may only escalate to a full-page warning if it holds a credential
   input; that guard is worth attacking.

10. **The scam-awareness exemption is a deliberate, disclosed trade.** A page
    that teaches about a scam quotes the scam's own words and so scores like
    one: a written example of a sheriff's fraud alert (a description of the
    tech-support scam plus the toll-free number it tells you *not* to ring)
    scored 7 against a threshold of 6, enough for "STOP. This is a scam." Two
    real awareness pages checked later, from the Better Business Bureau and a
    county sheriff, both scored 0: professional writers paraphrase the scam
    and rarely print its number, so this is rarer in the wild than the example
    suggested. Those pages are read by exactly the people Guardian is for, so
    `guardianAnalyze` caps the score below the caution threshold when two or
    more phrases from `GUARDIAN_TEACHING_MARKERS` appear
    (`data/scam-phrases.js`) — wording like "hang up", "Microsoft will never
    call you", "how to spot". Since 1.2.0 the cap also covers the caution band:
    it used to start at 6, so an article quoting just two scam phrases landed
    at 4 or 5 and still got a "might be a scam" strip.

    The cost is an evasion path, and it should be attacked: a scam page could
    plant two of those phrases, invisibly, to hold its own score down. Three
    things bound it. The cap applies **only** when the wording alone convicted
    the page — any look-alike domain, brand mimic, spoofed sender, insecure
    login or credential clone disables it. It cannot touch the threat-feed tier
    at all, which reaches the warning through a separate path and never through
    the score. And the on-device model still reads the page independently.
    Still, on a neutral domain with no address signal, this is a way to be
    quieter than Guardian should be. It was taken because the false positives
    are certain and recurring while the evasion is hypothetical, which is the
    same trade the rest of this document makes.

11. **A first-person account of a scam is still flagged.** The case measured
    is a page titled "My mom almost lost $8,000" that reads: "The screen said
    her computer is infected with a virus and to call Microsoft support at
    1-800-555-0142 immediately. She called. They asked for remote access and
    then told her to buy gift cards." It scores 7 against a threshold of 6.
    It is pure narrative with no advisory wording, so none of the teaching
    markers above apply. (An earlier version of this item quoted a paraphrase
    of that text, which scores 0; the external review caught that the quoted
    example did not reproduce.) Telling narrative from a scam page needs
    third-person detection ("she called", "my mother"), and testimonial-style
    scam pages use exactly that voice, so the obvious fix would cost real
    detection. Left as a known false positive; "This website is not a scam"
    in the popup softens it to the calm strip on later visits.

12. **Dismissing from inside the page.** Until 1.2.0 a page's own script could
    click Guardian's dismiss button. The warning vanished before it was read,
    the person's own report of that site was withdrawn, and two automatic page
    loads silenced Guardian on that site for good, with no real click at all.
    Now every Guardian control ignores synthetic events, and "This is not a
    scam, show me the page" on the warning only closes it: it logs the
    mistake and changes nothing lasting, neither how Guardian treats the site
    next time nor the red badge on the toolbar button. Any lasting change is
    made in the popup, which names the site it affects and cannot be reached
    by a page: "This website is not a scam" (the calm strip instead of the
    full warning from then on) and "Stop the reminders" (silence), both of
    which ask first, and "This is not a scam after all", which withdraws the
    person's own report. The popup acts on the page it described: if the tab
    has moved on by the time the person answers, nothing is decided. This is
    what the review asked for.

    1.2.0 as first published still let the in-page button soften the next
    warning on that site. With the button-swap above, a page could get that
    from a person pressing "Close this page", and the softening also outlived
    the person's own report: the next visit showed only the small reminder
    while the popup said "You reported this site". All of that is gone. What
    remains: a page can still trick a person into a real click on that button
    (clickjacking), or relabel it, and close its own warning that way. The
    badge stays, and nothing about the site changes.

    The price is a real one: someone who meets a false alarm sees the full
    warning again on every visit until they say otherwise in the popup. The
    popup offers that choice right on the warned page, including a page a
    threat feed lists (feeds have false positives too), and saying yes turns
    the warning on screen into the reminder at once. It is not offered on a
    page asking for a password, which is never softened, nor on a page the
    person reported (they withdraw the report instead), nor for a warning
    raised by a fake sign-in frame inside a page, which is not about the page.
    The red mark goes only once the page has stepped down; a page that
    put up a password box in the meantime keeps its full warning and its
    mark, and the popup says so.

    On a website many people share (a cloud-storage bucket, a paste site) or
    a big trusted one, "that one site" is one page: a decision, like a
    report, is stored under the page's address. Until the second review
    round it was stored under the hostname, so one "This is not a scam" on
    storage.googleapis.com quieted a listed phishing page in every other
    bucket. The stored address leaves out only query parameters that never
    say which page it is: share and campaign tags (?usp=sf_link, which
    Google adds to shared form links; utm_ and click identifiers), a Google
    Form's pre-filled answers, a signed storage link's credentials, and the
    parameters named for the visitor's own email address (email,
    login_hint and the like). So a victim's pre-filled address or a
    signature is not kept on the computer, and the same page reached with a
    share tag is still the reported page. Everything else in the query
    stays and must match: on forms.office.com/Pages/ResponsePage.aspx?id=...
    the query is the only thing that names the form, and on
    paypal.com/donate?business=... the charity's own email address is. Two
    broader first versions of this rule were caught by review before
    release: one dropped the query whenever the path had two segments (one
    reported Microsoft Form warned on every one), and one dropped any
    parameter whose value was an email address (one fake donation page
    warned on every PayPal donate page). Feed entries on trusted sites are
    matched the same way. A phisher who adds some other parameter of their
    own still gets past an exact entry. The trailing dot of a fully qualified name (docs.google.com.)
    is the same site for every report, feed entry and decision, including
    ones stored with the dot by earlier versions; a report used to keep the
    spelling it was made on, and the dotted spelling of a trusted site was
    trusted and not scanned.

    Reports made by versions before 1.2.0 on a trusted or shared site were
    saved as the whole site's name. They are not honoured there (they would
    warn on every page of Google), and 1.2.0 ignored them without a word;
    the popup now says so on that site and points to the Report button. A
    softening that the in-page button wrote on a site the person had
    reported is removed when Guardian is updated.

13. **The URLhaus key ships inside the package.** Anyone who unzips Guardian
    can read it. It is free and read-only and abuse.ch can revoke it, but one
    key shared by every installation is also one rate limit. The review's
    suggestion, a small server that fetches the lists once and republishes
    them for every installation to download and check locally, would keep the
    key off users' machines and give one place to repair a broken feed. Not
    built.

14. **Email detection is measured on a small corpus.** The review delivered
    five scam emails that Guardian missed (a tech-support email scored 0, a
    grandchild gift-card email 5). All five are now caught, by wording that
    counts in email only. Web pages are scored with exactly 1.1.2's phrases:
    three internal review rounds kept finding new wording that is a scam
    signal in an inbox and an ordinary sentence on a page - a support ticket
    saying "we detected a virus and removed it", a legal-aid page explaining
    that benefits stop in prison, crime news about bail, Spanish pages saying
    "send me the code", a parish raffle asking for shipping, a hospital form
    asking for a Medicare number. `test-pages/check-email-corpus.js` fails if
    any web-scored phrase changes or a new category is scored on the web.

    The email wording itself follows one rule: it counts a DEMAND, never a
    description. "You must pay a fee to release your inheritance" is the scam;
    "withholding must be applied before your winnings can be released" is a
    real state lottery, and "our service fee to remove the virus is $89" is a
    real repair shop. Both of those reached the full warning while the list
    held descriptions. And no wording added since 1.1.2 can unlock the bonus
    for a brand in the sender's display name or a Reply-To mismatch: those
    work exactly as in 1.1.2. Real senders named "Humana Medicare", "Microsoft
    365 Support - Campus IT", "Apple User Group" or "IRS Enrolled Agent" said
    the new words and, with that bonus, got the full warning.

    Two more rules came out of the review rounds. Wording that means
    something only beside a companion counts only then: a virus CLAIM only
    beside a request for remote access or a fee (a real Norton report says "we
    detected a virus" too), and "don't tell Mom" only inside a family
    emergency (a grandchild planning a surprise says it too). And no new
    phrase may contain an older one: "envíame una foto de la tarjeta"
    contained 1.1.2's "una foto de la tarjeta", so one sentence counted twice.

    Known misses, by choice, each listed in the test with the genuine email it
    collides with: a virus claim plus a remote-access request with no fee (a
    library help desk), a 419 "next of kin" letter (an estate lawyer), a
    "grand prize" delivery fee (a parish raffle's shipping), a Spanish
    inheritance with a processing fee (senior housing), and a "Social Security
    suspended" email asking you to verify your number (a brokerage opening an
    IRA). Measured on the corpus: the review's five, 10 of the other 10
    written variants, and 92 genuine emails and pages, 41 of them real mail
    with sender names. 90 stay quiet; the other two warned identically in
    1.1.2 (item 16). That corpus is written for the test, not a detection
    rate. A newsletter email that quotes the
    whole Medicare scam with no advice wording at all would still be warned
    about.

15. **Government programmes read as brands.** "Social Security" and
    "Medicare" are in the brand list, because scammers borrow both names. But
    the brand rule adds 5 when a page names a brand it is not hosted by and
    asks for a password, and a pharmacy's Medicare Part D sign-in or a tax
    preparer's login does exactly that. Both reach a caution strip (5). This
    is older than 1.2.0 and was found while checking 1.2.0's email changes; it
    is not fixed yet. The likely fix is to treat programmes that many
    legitimate businesses administer differently from companies, which only
    their own domain should be asking you to sign in to. The same list drives
    the email display-name rule: an insurer writing as "Humana Medicare" that
    asks the reader to verify an account still gets the spoofed-sender bonus,
    as in 1.1.2. Wording added since then never unlocks it (item 14).

16. **A photo of a card reads as a gift-card scam.** 1.1.2's gift-card
    wording includes "take a photo of the card" and "una foto de la tarjeta".
    The scam asks for a photo of the back of a gift card; a family member or a
    pharmacy asks for a photo of an insurance or Medicare card in exactly
    those words. Alone that scores 5, one short of the warning; with a word of
    urgency ("hágalo de inmediato") or a Reply-To on another domain it
    reaches the full gift-card warning. Found by the last review round on
    Spanish family and pharmacy emails, and older than 1.2.0, which leaves
    every web-scored phrase exactly as 1.1.2 had it. The fix is to name the
    gift card in those phrases, and it needs its own false-positive check
    because it changes how web pages are scored too.

## External review, November 2026

An independent reviewer examined 1.1.2: source review, visits to listed
phishing pages in a disposable VM, twelve test emails delivered to a real
Gmail inbox, a network capture of a page scan, and a 200% zoom check. Every
finding that could be checked against the code was confirmed before anything
was changed. What it found, and what 1.2.0 does about it:

| Finding | 1.2.0 | Checked by |
|---|---|---|
| URLhaus answers 410; the malware list was silently empty | keyed export, real error recorded, status in the popup, 14-day limit on stale data | `check-feeds.js` |
| A page could plant or delete the warning element | tracks its own element and buttons, puts it back (in Gmail too), toolbar badge kept until the person leaves the page, popup shows the warning | `check-page-trust.js`, `check-trust.js`, `check-e2e.js` |
| A page could dismiss the warning and change protection | trusted clicks only; the in-page button only closes the warning; every lasting change ("This website is not a scam", silence, withdrawing a report) is made in the popup, naming the site | `check-page-trust.js`, `check-trust.js`, `check-e2e.js` |
| Green answer when the AI check never finished; AI "safe" overriding caution | its own answer; caution kept in the popup and on the page; the green answer says it covers only this page | `check-popup-verdicts.js`, `check-e2e.js` |
| Personal reports and exact feed entries ignored on trusted sites | checked first, scoped to the one page, found with a query added or a trailing dot | `check-trust.js`, `check-page-trust.js`, `check-popup-verdicts.js`, `check-e2e.js` |
| "Report to Google" sends the full address while the footer promised otherwise | query and fragment removed, address shown first, footer corrected | `check-popup-verdicts.js` |
| Email subjects in local history; email text in a Gmail page attribute | removed | `check-email-corpus.js` |
| Scam emails missed | four new patterns behind a paired corpus gate | `check-email-corpus.js` |
| Close below the visible area at 200% zoom | the buttons stay at the bottom of the warning; checked live in Chrome at 100, 150, 200 and 300% in the review's 672 by 402 window | `check-page-trust.js`, `test-pages/zoom-warning.html` |
| A caution on a password page over http named no risk | it says the password would travel over an unencrypted connection, and stays after an AI "safe" | `check-e2e.js` |
| The download cover did not say what undo does | the undo says it puts the button back, and that it stops covering buttons on this site | `check-page-trust.js` |
| Unused `openphish.com` permission | removed | `manifest.json` |
| This file wrong about URLhaus, the permissions table and item 11 | corrected | |

Two further rounds then attacked the fixes themselves, each finding
checked by a separate reviewer trying to disprove it. They found, among
others: reporting the scam email you were reading would have marked your
whole Gmail inbox as a scam (Gmail keeps every view after the "#"); a
dismissal on a shared host quieted every other tenant (item 12); the toolbar
mark cleared whenever an advert reloaded; the popup took the answer of
whichever frame replied first, so a scareware advert could make it call a
trusted page a scam; and the new email wording leaking onto web pages and
into display names (item 14). All are fixed and pinned by tests;
`test-pages/check-e2e.js` runs the real worker, page and popup against each
other, because that is where most of these lived.

After 1.2.0 was merged, every ask in the review (about sixty, counting the
appendix) was checked against the code again, assuming each was not fixed
until a test or a live check showed otherwise. That found the button swap
(item 4), the in-page softening the review had asked to remove (item 12),
the AI "safe" race (item 3), a query or a trailing dot hiding a reported or
listed page on a trusted site, the toolbar mark of a fake sign-in frame
lost on a trusted page, a Gmail warning that never came back once removed,
and reports from older versions ignored without a word. All are fixed and
pinned by tests that fail on the old code.

Not changed: there is still no Chrome Web Store listing (publishing needs the
project's own developer account); the list-distribution server (item 13); and
there has been no session with older adults yet (item 7). The review
recommends that session as the next step, and this file agrees. Also still
open from the review: the popup does not say whether the on-device AI works on
this computer, and pilot testers have no button to share Guardian's status;
the setup guide has no pictures; nobody has listened to the warnings with a
screen reader; the two-page test of a look-alike address that redirects at
once, the check of real download sites, and the network capture have not been
repeated on 1.2.0. "This was the real download" on a covered button still
switches the download shield off for that whole site from inside the page;
it now says so before it is pressed, and the scam warnings are not affected.
