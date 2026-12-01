// Build the practice mode into ONE self-contained HTML file.
//
//   node tools/build-practice.js
//
// The sources stay separate for editing, but what gets handed to anyone is a
// single file with the styles and scripts inlined. A page that depends on
// sibling files renders as raw unstyled text the moment it is opened on its
// own - emailed, dragged into a browser, opened from a chat attachment - which
// is exactly how this tool is going to be shared.
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const SRC = path.join(ROOT, "practice");
const OUT = path.join(SRC, "guardian-practice.html");

let html = fs.readFileSync(path.join(SRC, "practice.html"), "utf8");

// Inline the stylesheet.
html = html.replace(/<link rel="stylesheet" href="([^"]+)"\s*\/?>/g, (m, href) => {
  const css = fs.readFileSync(path.join(SRC, href), "utf8");
  return "<style>\n" + css + "\n  </style>";
});

// Inline the scripts, in the order they were listed.
html = html.replace(/<script src="([^"]+)"><\/script>/g, (m, src) => {
  const js = fs.readFileSync(path.join(SRC, src), "utf8");
  return "<script>\n" + js + "\n  </script>";
});

// A note for whoever opens the file rather than the folder.
html = html.replace("<title>Guardian practice</title>",
  "<title>Guardian practice</title>\n  <!-- Built by tools/build-practice.js from the files in practice/.\n" +
  "       Everything is inlined so this one file works on its own: no folder,\n" +
  "       no internet, no extension. Edit the sources, not this. -->");

fs.writeFileSync(OUT, html);

// Verify it really is self-contained.
let fails = 0;
const leftover = html.match(/(?:src|href)="(?!data:|#)[^"]+"/g) || [];
if (leftover.length) {
  fails++;
  console.log("still refers to outside files: " + leftover.join(", "));
}
for (const needed of ["GUARDIAN_SCENARIOS", "DOMContentLoaded", "practice spotting"]) {
  if (!new RegExp(needed, "i").test(html)) {
    fails++;
    console.log("missing from the build: " + needed);
  }
}
console.log("built " + path.relative(ROOT, OUT) + "  (" +
  Math.round(html.length / 1024) + " KB, one file)");
console.log(fails === 0 ? "SELF-CONTAINED - no external references"
                        : "FAIL (" + fails + ")");
process.exit(fails === 0 ? 0 : 1);
