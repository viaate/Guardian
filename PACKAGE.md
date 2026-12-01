# What is in this package

Guardian 1.2.0, 39 files.

Unzip it, then load the folder through chrome://extensions with Developer
mode turned on and "Load unpacked". Nothing needs building.

## Checks you can run without a browser

    node test-pages/selftest-node.js    the false-positive guarantees
    node test-pages/check-refs.js       every function called is defined
    node test-pages/check-ui.js         popup and warning structure
    node test-pages/check-worker.js     service worker behaviour
    node test-pages/check-warnings.js   warning ladder and impersonation
    node test-pages/check-firstrun.js   a brand-new install, and hangs
    node test-pages/check-feeds.js      scam-list downloads, errors and age
    node test-pages/check-trust.js      who may change protection, trusted pages
    node test-pages/check-page-trust.js a web page cannot dismiss or hide a warning
    node test-pages/check-popup-verdicts.js  the popup's answers
    node test-pages/check-email-corpus.js    scam emails caught, real ones left alone
    node test-pages/check-e2e.js        the worker, the page and the popup together

test-pages/neutralizer-selftest.html is the browser half: open it and the
title should read PASS.

## Scam lists

The malware list (URLhaus) is NOT switched on in this package: it needs a
free abuse.ch Auth-Key, and none was supplied when it was built. The
phishing list works without one.

## Deliberately not included

README.md and SETUP.md mention some of these. They are in the source
repository, not in this package.

- .gitattributes
- .gitignore
- PACKAGE.md
- test-pages/zoom-warning.html
- tools/build-practice.js
- tools/package.js

The fake-*.html and reported-scam-site.html files are practice pages that
imitate phishing sign-in forms and scam alerts. They are safe to open, but
they look exactly like what antivirus software is built to catch, and a zip
that trips a scanner does not get read. demo/guardian-demo.html is a
presentation reel, not part of the extension. NOTES.md and TODO.md are
working notes.
