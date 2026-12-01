// Build the release package.
//
//   node tools/package.js
//
// Produces a folder that loads directly through chrome://extensions, and
// validates it against its own manifest before declaring success: an earlier
// hand-built package silently omitted background.js and looked perfectly fine
// in a file listing while being a dead extension.
//
// The URLhaus malware list needs a free abuse.ch Auth-Key. Put it in
// feed-key.txt at the top of the repository (ignored by git), or in the
// GUARDIAN_URLHAUS_KEY environment variable. It is written into the PACKAGED
// copy of data/feed-config.js only, never into the repository, and never
// printed. Without it the package works, minus the malware list, and says so.
//
// GUARDIAN_PACKAGE_OUT=<folder> builds somewhere other than the Desktop
// (used to try the packager without touching it).
const fs = require("fs");
const path = require("path");
const cp = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const OUT = process.env.GUARDIAN_PACKAGE_OUT
  ? path.resolve(process.env.GUARDIAN_PACKAGE_OUT)
  : path.join(require("os").homedir(), "Desktop", "Guardian-v" +
    JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8")).version);

// Where the key comes from, if anywhere. The key itself is never printed: the
// build log ends up pasted into chats and issues.
const FEED_CONFIG = "data/feed-config.js";
const EMPTY_KEY_LINE = /const GUARDIAN_URLHAUS_AUTH_KEY = "";/;
function readFeedKey() {
  const env = (process.env.GUARDIAN_URLHAUS_KEY || "").trim();
  if (env) return { key: env, from: "the GUARDIAN_URLHAUS_KEY environment variable" };
  const p = path.join(ROOT, "feed-key.txt");
  if (fs.existsSync(p)) {
    const first = fs.readFileSync(p, "utf8").replace(/^\uFEFF/, "").split(/\r?\n/)[0];
    return { key: first.trim(), from: "feed-key.txt" };
  }
  return { key: "", from: "" };
}
const feedKey = readFeedKey();
// The same rule the worker applies: a plain token, because it is pasted into a
// URL path. The worker would ignore anything else, silently.
const feedKeyValid = /^[A-Za-z0-9_-]{8,200}$/.test(feedKey.key);

const KEEP_DIRS = ["data", "content", "popup", "banner", "icons"];
const KEEP_FILES = ["manifest.json", "background.js", "README.md", "SECURITY.md", "SETUP.md"];
const KEEP_TESTS = [
  "test-pages/selftest-node.js",
  "test-pages/check-refs.js",
  "test-pages/check-ui.js",
  "test-pages/check-worker.js",
  "test-pages/check-warnings.js",
  "test-pages/check-remote.js",
  "test-pages/check-exemption.js",
  "test-pages/check-firstrun.js",
  "test-pages/check-feeds.js",
  "test-pages/check-trust.js",
  "test-pages/check-page-trust.js",
  "test-pages/check-popup-verdicts.js",
  "test-pages/check-email-corpus.js",
  "test-pages/check-e2e.js",
  "test-pages/lib/e2e-world.js",
  "test-pages/neutralizer-selftest.html"
];

const tracked = cp.execSync("git ls-files", { cwd: ROOT }).toString().trim().split("\n");
const ship = tracked.filter((f) =>
  KEEP_FILES.includes(f) || KEEP_TESTS.includes(f) ||
  KEEP_DIRS.some((d) => f.startsWith(d + "/"))
);
const omitted = tracked.filter((f) => !ship.includes(f));

fs.rmSync(OUT, { recursive: true, force: true });
for (const f of ship) {
  const t = path.join(OUT, f);
  fs.mkdirSync(path.dirname(t), { recursive: true });
  fs.copyFileSync(path.join(ROOT, f), t);
}

const man = JSON.parse(fs.readFileSync(path.join(OUT, "manifest.json"), "utf8"));
const NL = String.fromCharCode(10);

// README and SETUP describe practice pages and a demo reel that the package
// does not carry. Say so inside the package rather than leaving the recipient
// to find out.
const note = [
  "# What is in this package",
  "",
  "Guardian " + man.version + ", " + (ship.length + 1) + " files.",
  "",
  "Unzip it, then load the folder through chrome://extensions with Developer",
  "mode turned on and \"Load unpacked\". Nothing needs building.",
  "",
  "## Checks you can run without a browser",
  "",
  "    node test-pages/selftest-node.js    the false-positive guarantees",
  "    node test-pages/check-refs.js       every function called is defined",
  "    node test-pages/check-ui.js         popup and warning structure",
  "    node test-pages/check-worker.js     service worker behaviour",
  "    node test-pages/check-warnings.js   warning ladder and impersonation",
  "    node test-pages/check-firstrun.js   a brand-new install, and hangs",
  "    node test-pages/check-feeds.js      scam-list downloads, errors and age",
  "    node test-pages/check-trust.js      who may change protection, trusted pages",
  "    node test-pages/check-page-trust.js a web page cannot dismiss or hide a warning",
  "    node test-pages/check-popup-verdicts.js  the popup's answers",
  "    node test-pages/check-email-corpus.js    scam emails caught, real ones left alone",
  "    node test-pages/check-e2e.js        the worker, the page and the popup together",
  "",
  "test-pages/neutralizer-selftest.html is the browser half: open it and the",
  "title should read PASS.",
  "",
  "## Scam lists",
  "",
  feedKey.key && feedKeyValid
    ? "The malware list (URLhaus) is switched on in this package: data/feed-config.js\n" +
      "holds an abuse.ch Auth-Key. Share this package only with people you would\n" +
      "give that key to."
    : "The malware list (URLhaus) is NOT switched on in this package: it needs a\n" +
      "free abuse.ch Auth-Key, and none was supplied when it was built. The\n" +
      "phishing list works without one.",
  "",
  "## Deliberately not included",
  "",
  "README.md and SETUP.md mention some of these. They are in the source",
  "repository, not in this package.",
  ""
].concat(omitted.map((f) => "- " + f)).concat([
  "",
  "The fake-*.html and reported-scam-site.html files are practice pages that",
  "imitate phishing sign-in forms and scam alerts. They are safe to open, but",
  "they look exactly like what antivirus software is built to catch, and a zip",
  "that trips a scanner does not get read. demo/guardian-demo.html is a",
  "presentation reel, not part of the extension. NOTES.md and TODO.md are",
  "working notes.",
  ""
]).join(NL);
fs.writeFileSync(path.join(OUT, "PACKAGE.md"), note);

// --- validate the PACKAGE, not the repo it came from ------------------------
let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const need = [];
if (man.background && man.background.service_worker) need.push(man.background.service_worker);
for (const cs of man.content_scripts || []) need.push(...(cs.js || []), ...(cs.css || []));
if (man.action && man.action.default_popup) need.push(man.action.default_popup);
for (const k of Object.keys(man.icons || {})) need.push(man.icons[k]);
for (const k of Object.keys((man.action || {}).default_icon || {})) need.push(man.action.default_icon[k]);
for (const r of man.web_accessible_resources || []) need.push(...(r.resources || []));
for (const f of need) if (!fs.existsSync(path.join(OUT, f))) bad("manifest needs " + f);

// --- the URLhaus key: into the PACKAGE only ---------------------------------
// The repository copy must stay empty. A key committed there is a key anyone
// who can read the code can use, and abuse.ch revokes keys that are abused.
if (tracked.includes("feed-key.txt")) bad("feed-key.txt is committed: remove it from git");
const repoCfg = path.join(ROOT, FEED_CONFIG);
if (fs.existsSync(repoCfg) && !EMPTY_KEY_LINE.test(fs.readFileSync(repoCfg, "utf8"))) {
  bad(FEED_CONFIG + " in the repository must hold an empty key; put the key in feed-key.txt");
}
let malwareListOn = false;
const pkgCfg = path.join(OUT, FEED_CONFIG);
if (!fs.existsSync(pkgCfg)) {
  bad("the package has no " + FEED_CONFIG + " (is it committed?)");
} else if (feedKey.key) {
  if (!feedKeyValid) {
    bad("the URLhaus key from " + feedKey.from + " is not a plain token (letters, digits, - and _)");
  } else {
    const src = fs.readFileSync(pkgCfg, "utf8");
    if (!EMPTY_KEY_LINE.test(src)) {
      bad("could not find the empty key line in the packaged " + FEED_CONFIG);
    } else {
      fs.writeFileSync(pkgCfg, src.replace(EMPTY_KEY_LINE,
        () => "const GUARDIAN_URLHAUS_AUTH_KEY = " + JSON.stringify(feedKey.key) + ";"));
      malwareListOn = fs.readFileSync(pkgCfg, "utf8").includes(JSON.stringify(feedKey.key));
      if (!malwareListOn) bad("the key did not reach the packaged " + FEED_CONFIG);
    }
  }
}
console.log(malwareListOn
  ? "malware list (URLhaus): ENABLED in this package (key from " + feedKey.from + ")"
  : "malware list (URLhaus): NOT enabled - put the free abuse.ch Auth-Key in feed-key.txt to switch it on");

const bg = fs.readFileSync(path.join(OUT, "background.js"), "utf8");
const imp = bg.match(/importScripts\(([^)]*)\)/);
if (imp) for (const m of imp[1].match(/"[^"]+"/g) || []) {
  const f = m.slice(1, -1);
  if (!fs.existsSync(path.join(OUT, f))) bad("importScripts needs " + f);
}
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p);
    else if (e.name.endsWith(".html")) {
      for (const m of fs.readFileSync(p, "utf8").match(/<script src="([^"]+)"/g) || []) {
        const src = m.match(/src="([^"]+)"/)[1];
        if (/^https?:/.test(src)) continue;
        if (!fs.existsSync(path.resolve(path.dirname(p), src))) {
          bad(path.relative(OUT, p) + " needs " + src);
        }
      }
    }
  }
})(OUT);
for (const f of ship) if (/fake-|reported-scam/.test(f)) bad("ships a scam imitation: " + f);
// practice/ is a separate teaching tool, not part of the extension.
for (const f of ship) if (f.startsWith("practice/")) bad("practice mode must not ship in the extension: " + f);

// Every file this script CLAIMS to ship must actually be there. git ls-files
// only lists tracked files, so a newly written check silently vanished from
// the package while the build still reported success.
for (const f of KEEP_FILES.concat(KEEP_TESTS)) {
  if (!fs.existsSync(path.join(OUT, f))) {
    bad("meant to ship " + f + " but it is missing (is it committed?)");
  }
}

// Zipped here rather than by hand. PowerShell's Compress-Archive writes
// entry names with backslashes, which is not what the ZIP format specifies,
// and tools that unpack it strictly either warn or mangle the paths.
if (fails === 0) {
  const zip = OUT + ".zip";
  try {
    fs.rmSync(zip, { force: true });
    const ps = [
      "Add-Type -AssemblyName System.IO.Compression.FileSystem;",
      "Add-Type -AssemblyName System.IO.Compression;",
      "$a=[System.IO.Compression.ZipFile]::Open('" + zip + "',1);",
      "Get-ChildItem -Path '" + OUT + "' -Recurse -File | ForEach-Object {",
      "$r=$_.FullName.Substring(" + (OUT.length + 1) + ").Replace([char]92,[char]47);",
      "[void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($a,$_.FullName,$r,1)};",
      "$a.Dispose()"
    ].join(" ");
    cp.execFileSync("powershell", ["-NoProfile", "-Command", ps], { stdio: "ignore" });
    console.log("zipped to " + zip);
  } catch (e) {
    console.log("zip step failed: " + e.message);
  }
}

console.log("packaged " + (ship.length + 1) + " files to " + OUT);
console.log(fails === 0 ? "PACKAGE VALID - every referenced file present"
                        : "FAIL (" + fails + ")");
process.exit(fails === 0 ? 0 : 1);
