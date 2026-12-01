// Settings for the downloaded scam lists.
//
// The URLhaus malware list (abuse.ch) needs a free Auth-Key since October
// 2026, and the key goes IN THE ADDRESS of every download. It is left empty
// here on purpose, because this file is committed: a key in the repository is
// a key anyone who can see the code can use (and get revoked).
//
// How the key gets into a real install: put it in a file called feed-key.txt
// at the top of the repository (that file is in .gitignore), or set the
// GUARDIAN_URLHAUS_KEY environment variable, then run
//
//     node tools/package.js
//
// The packager writes the key into the PACKAGED copy of this file only. The
// copy in the repository stays empty.
//
// With no key, Guardian makes no request to URLhaus at all and records the
// malware list as "needs-key", so the gap is visible instead of silent. The
// phishing list keeps working either way.
const GUARDIAN_URLHAUS_AUTH_KEY = "";
