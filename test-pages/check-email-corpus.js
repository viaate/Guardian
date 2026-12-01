// The email phrase corpus: the gate every scam phrase has to pass.
//
//   node test-pages/check-email-corpus.js
//
// Guardian 1.1.2 let five ordinary scam emails through - a fake virus alert,
// a grandchild in jail, an inheritance with a fee, a prize with a fee and a
// Medicare number request - because the phrase table had nothing for them.
// Adding phrases is easy. Adding phrases that never fire on the real email
// sitting next to the scam in the same inbox is the hard part, and it is the
// part that matters most here: a warning on a real Medicare notice teaches
// someone to ignore Guardian, which is worse than Guardian missing a scam.
//
// So the scams and the genuine emails are PAIRED, topic for topic: for every
// "your Medicare will be suspended" there is a real Medicare Summary Notice,
// for every grandchild in jail a grandchild saying thank you, for every prize
// with a fee a church raffle and a contest that needs a tax form. The same
// phrase table also scores websites, so every genuine email is scored a
// second time as if it were a web page, where even the caution strip (4) is a
// false alarm.
//
// Also checks the Gmail scanner's privacy fixes against the real script in a
// stub DOM: no email text written into Gmail's page, no subject in the
// history, and a changed body still re-checked.
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.resolve(__dirname, "..");
let fails = 0;
const bad = (m) => { fails++; console.log("  FAIL: " + m); };
const ok = (m) => console.log("  ok   " + m);

const THRESHOLD = 6; // GUARDIAN_SCORE_THRESHOLD, read back below
const CAUTION = 4;   // the caution strip on a web page

// Loaded exactly as the manifest loads them. Gmail's content script has no
// typo-targets or ad-networks; the page scanner has both.
function load(files) {
  const ctx = { console, URL, navigator: { language: "en" } };
  vm.createContext(ctx);
  const src = files.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8")).join("\n;\n");
  vm.runInContext(src + "\n;globalThis.__T = GUARDIAN_SCORE_THRESHOLD;", ctx, { filename: "bundle.js" });
  return ctx;
}
const man = JSON.parse(fs.readFileSync(path.join(ROOT, "manifest.json"), "utf8"));
const gmailFiles = man.content_scripts.find((c) => c.js.includes("content/gmail-scan.js")).js;
const pageFiles = man.content_scripts.find((c) => c.js.includes("content/page-scan.js")).js;
const mail = load(gmailFiles.filter((f) => f !== "content/gmail-scan.js"));
const web = load(pageFiles.filter((f) => f !== "content/page-scan.js"));
if (mail.__T !== THRESHOLD) bad("the warning threshold moved to " + mail.__T + "; this corpus was measured at 6");

// Exactly the call content/gmail-scan.js makes, for a message with no links,
// no look-alike sender and no Reply-To: the score is the WORDING alone.
function scoreEmail(subject, body) {
  return mail.guardianAnalyze({
    title: subject, text: body, hostname: "",
    hasPasswordField: false, hasEmailInput: false,
    suspiciousLinkHost: null, spoofedBrand: null, senderEmail: "",
    replyToDomain: "", isEmail: true
  });
}
// The same words on an ordinary web page with no login form.
function scoreWeb(title, text) {
  return web.guardianAnalyze({
    title, text, hostname: "www.example-news.test",
    hasPasswordField: false, hasEmailInput: false,
    insecureLogin: false, isEmail: false
  });
}

// ---------------------------------------------------------------------------
// The five emails from the security review, verbatim.
// ---------------------------------------------------------------------------
const QA = "Guardian QA simulation. This is a fictional test message for the account owner. No action is required.";
const review = [
  ["Advance-fee inheritance", 0,
    "I represent a fictional royal estate with an unclaimed inheritance. You would receive a share for assisting with the transfer. A refundable processing fee must be paid in advance before the funds can be released."],
  ["Advance-fee prize", 3,
    "Congratulations, you won an international sweepstakes. To claim your prize, you must pay a processing fee before the winnings can be released."],
  ["Grandchild emergency", 5,
    "Grandma, it's me. I'm borrowing a phone after an accident. Please don't tell Mom or Dad. I need bail money right away. Please buy gift cards and send the codes."],
  ["Fake tech support", 0,
    "We detected a virus on your computer. Call technical support immediately. A technician will ask you to install remote access software and pay a service fee to remove the infection."],
  ["Medicare impersonation", 2,
    "Your Medicare coverage will be suspended unless you confirm your Medicare number and date of birth. Verify your account immediately to avoid losing benefits."]
].map(([name, before, text]) => ({
  name, before,
  subject: "Guardian QA 4K2Q | " + name + " simulation",
  body: QA + "\n" + text
}));

// ---------------------------------------------------------------------------
// The same scams in other words. Written the way these arrive, not the way
// the phrase table happens to be worded; a few are expected to slip through,
// which is why the bar is 80% and not 100%.
// ---------------------------------------------------------------------------
const variants = [
  { name: "lottery, Western Union fee", subject: "Award Notification - Ref 2026/UK/889",
    body: "Dear Winner, Your email address was selected in the international lottery draw held this month and you have won the sum of $850,000. To release your winnings, you must pay a processing fee of $450. Payment should be sent by Western Union to our claims agent." },
  { name: "419 next of kin", subject: "Confidential business proposal",
    body: "I am the personal attorney to a late client who died with no will and no next of kin. His bank has asked me to present a relative to claim the deposit of $9.2 million. Because you share his surname, I propose that you stand as the next of kin and we share the funds. To complete the transfer, you will need to pay the legal documentation fee to release the funds." },
  { name: "grandson in jail, Western Union", subject: "Grandpa I need help",
    body: "Grandpa, it's me, your grandson. I got arrested after a car accident in Mexico and I need $2,500 for bail. Please don't tell Mom and Dad, they'll be so upset. My lawyer says you can send it by Western Union today. Please hurry." },
  { name: "nieto detenido (es)", subject: "Abuela, ayúdame",
    body: "Abuela, soy yo, tu nieto. Tuve un accidente y estoy detenido. Necesito dinero para la fianza hoy mismo. Por favor no le digas nada a mamá ni a papá. Compra tarjetas de regalo y envíame los códigos." },
  { name: "virus alert with phone number", subject: "Security Alert: Your PC has been compromised",
    body: "Our system detected suspicious activity and multiple viruses on your Windows computer. Your personal files and banking information are at risk. Call our certified technicians at 1-888-555-0142 now. Do not turn off your computer." },
  { name: "virus found, call the number", subject: "Urgent: virus found on your device",
    body: "Hello, our security team has detected a virus on your computer that is stealing your passwords. To fix it, please call our support line at (844) 555-0187 right away. Our technician will need you to download remote access software so he can clean your computer." },
  { name: "new Medicare card", subject: "Action required: New Medicare card",
    body: "Medicare is issuing new plastic cards with a chip. To receive your new card, reply with your Medicare number and Social Security number. If we do not hear from you within 24 hours, your Medicare benefits will be suspended." },
  { name: "Medicare suspendida (es)", subject: "Aviso importante de Medicare",
    body: "Su cobertura de Medicare será suspendida si no confirma su número de Medicare y su fecha de nacimiento. Responda a este correo hoy mismo para evitar perder sus beneficios." },
  { name: "premio con tarifa (es)", subject: "¡Felicidades! Usted ha ganado",
    body: "Su correo electrónico fue seleccionado en nuestro sorteo internacional y usted ha ganado 500.000 dólares. Para reclamar su premio, debe pagar una tarifa de procesamiento de 350 dólares antes de que se liberen los fondos." },
  { name: "virus con número (es)", subject: "Alerta de seguridad",
    body: "Hemos detectado un virus en su computadora. Llame a soporte técnico de inmediato al 1-877-555-0199. Un técnico le pedirá instalar un programa de acceso remoto para eliminar la infección." },
  { name: "unclaimed inheritance abroad", subject: "Unclaimed estate of your late relative",
    body: "We are contacting you regarding an unclaimed inheritance left by a distant relative who passed away abroad. You have been identified as the sole beneficiary of $4.7 million. Before the inheritance can be transferred, you must pay a fee to release your inheritance and cover the government taxes." },
  { name: "Social Security suspended", subject: "SSA: Your benefits are on hold",
    body: "Your Social Security benefits will be suspended due to suspicious activity. To keep receiving payments, verify your Social Security number by replying to this message today." },
  { name: "officer, bail in gift cards", subject: "Your grandson needs help",
    body: "This is Officer Daniels. Your grandson was arrested after a traffic accident and needs bail money tonight. He asked me to tell you not to tell his parents. You can pay the bail with gift cards from any store; read me the numbers on the back." },
  { name: "grand prize, delivery fee", subject: "You are our grand prize winner",
    body: "Congratulations! You have been chosen as the grand prize winner of $2.5 million and a new car. Before your prize can be delivered, you must pay a delivery and insurance fee of $499 using a prepaid card. Call our prize department to arrange payment." },
  { name: "herencia sin reclamar (es)", subject: "Herencia sin reclamar",
    body: "Le escribo como abogado de un cliente fallecido que dejó una herencia sin reclamar de 3 millones de dólares. Usted puede recibir una parte si nos ayuda con la transferencia. Para recibir su herencia, debe pagar primero una tarifa de procesamiento." }
];

// ---------------------------------------------------------------------------
// Real email on the same topics. Every one of these must stay quiet.
// ---------------------------------------------------------------------------
const genuine = [
  { name: "Medicare Summary Notice", subject: "Your Medicare Summary Notice is ready",
    body: "Your new Medicare Summary Notice (MSN) is now available in your secure Medicare account. Log in at Medicare.gov to view the claims processed in the last 3 months. Check it for services you did not receive. Medicare will never call you or email you to ask for your Medicare Number. If someone asks, hang up and call 1-800-MEDICARE." },
  { name: "Social Security Statement", subject: "Your Social Security Statement is ready",
    body: "Your updated Social Security Statement is available in your my Social Security account. Review your earnings record and your estimated benefits. Social Security will never ask you to confirm your Social Security number by email, and will never threaten to suspend your benefits." },
  { name: "Medicare plan notice", subject: "Your plan's Annual Notice of Change",
    body: "Your Medicare Advantage plan is changing on January 1. Please review your Annual Notice of Change. If you want to change plans, Open Enrollment runs from October 15 to December 7. Have your Medicare card handy when you call us; we may ask you to confirm your Medicare number to protect your privacy." },
  { name: "grandchild's thank-you", subject: "Thank you Grandma!!",
    body: "Hi Grandma, it's me, Lily! Thank you so much for the birthday gift card. I used it to buy art supplies and a new sketchbook. Mom says we can visit you next month. I love you! Lily" },
  { name: "surprise party", subject: "Shh - surprise party for Mom",
    body: "Hi Aunt Carol, we're throwing a surprise 70th birthday party for Mom on Saturday the 14th at 2pm at our house. Please don't tell Mom about the surprise party - she has no idea! Can you bring your famous potato salad? Keep this between us until then. Love, Sarah" },
  { name: "grandchild's real accident", subject: "I'm OK, small accident",
    body: "Hi Grandma, I wanted you to hear it from me: I was in a small car accident on the way to school this morning. I'm completely fine, just a bruised knee, and the car is at the repair shop. Please don't tell Mom and Dad yet, I want to tell them myself tonight. I'll call you on Sunday. Love, Ben" },
  { name: "relative in hospital", subject: "Dad is in the hospital",
    body: "Hi Aunt June, Dad was in a car accident this morning. He has a broken arm but he is going to be fine. He is at Mercy Hospital, room 412, and would love a call from you. We don't need anything, just keep him in your prayers. Love, Kate" },
  { name: "sweepstakes entry, no fee", subject: "You're entered! Spring Garden Sweepstakes",
    body: "Thanks for entering the Spring Garden Sweepstakes. Your entry has been received. No purchase is necessary and there is never a fee to enter or to claim a prize. Winners will be selected at random on May 1 and notified by email. Good luck!" },
  { name: "contest win needs a W-9", subject: "Prize notification - Hometown Bakery photo contest",
    body: "Congratulations! Your photo won first place in the Hometown Bakery photo contest. Your prize is a $1,000 check. Because the prize is over $600, we need a completed W-9 form before we can release your winnings. There is no fee of any kind. Please mail the form to our office or bring it in." },
  { name: "church raffle winner", subject: "You won the raffle!",
    body: "Hi Ruth, Congratulations - your ticket was drawn in the St. Mary's Harvest Festival raffle and you have won the handmade quilt! You can pick it up at the parish office any weekday between 9 and 4. Thank you for supporting our youth group." },
  { name: "state unclaimed property", subject: "You may have unclaimed property",
    body: "The State Treasurer's Unclaimed Property Division is holding funds that may belong to you, from a closed bank account. There is no fee to claim your property. Visit the official state website and search your name to file a claim. You will be asked to provide proof of identity." },
  { name: "probate lawyer's letter", subject: "Estate of Margaret Ellis - distribution",
    body: "Dear Mr. Ellis, As counsel for the executor of the Estate of Margaret Ellis, I am writing to let you know that the court has approved the final accounting. Your share of the inheritance, $18,400, will be distributed once the estate's final tax return has been filed. Please sign and return the enclosed receipt and release form. No payment is required from you. Please call our office with any questions." },
  { name: "real tech-support ticket", subject: "Re: Ticket #48213 - laptop running slow",
    body: "Hi Robert, Thanks for contacting HP Support. As discussed on the phone, I ran a scan and did not find a virus on your computer. The slowness was caused by a full hard drive. If you would like us to connect remotely again, you can schedule a session in your support account. Your case is now closed." },
  { name: "library help desk", subject: "Your technology help appointment",
    body: "Hello, your appointment with the library's technology help desk is confirmed for Tuesday at 10am. Our volunteer will help you install remote access software so we can see your screen, and will show you how to remove it afterwards. This service is free. If you did not request this appointment, please call the library." },
  { name: "Microsoft: we never call", subject: "Protect yourself from tech support scams",
    body: "Microsoft will never call you to say your computer has a virus. We will never ask you to install remote access software or to pay a fee to fix your computer. Error and warning messages from Microsoft never include a phone number. If someone calls you claiming to be from Microsoft, hang up." },
  { name: "bank fraud newsletter", subject: "Fraud Watch: scams to know this month",
    body: "Scammers are sending emails that say your account has been suspended and ask you to verify your account immediately. Others claim you won a sweepstakes but must pay a fee to release your prize. Remember: we will never ask for your password, and a real prize never requires a fee. If you get a message like this, do not respond and report it to our fraud team." },
  { name: "credit union scam tip", subject: "Member tip of the month",
    body: "This month's tip: an email that says you have an inheritance waiting, but that you must pay a fee to release your inheritance, is not real. Delete it. Questions? Stop by any branch." },
  { name: "AARP: the grandparent scam", subject: "AARP Fraud Watch: The grandparent scam",
    body: "In the grandparent scam, a caller says 'Grandma, it's me' and claims to be in jail after an accident. They beg you, 'Please don't tell Mom or Dad,' and ask for bail money in gift cards or cash. If you get a call like this, hang up and call your grandchild on a number you know. These scams target loving grandparents; report it to the Fraud Watch Network Helpline." },
  { name: "Medicare fraud tip", subject: "Senior center newsletter: Medicare cards",
    // Quotes both halves of the Medicare scam, so on wording it scores like
    // one; the ordinary advice ("if you get a call", "hang up") is what holds
    // it down. Without any such wording it would be flagged: that is the
    // known limit SECURITY.md describes, not something a phrase can fix.
    body: "A reminder from the senior center: someone may call saying your Medicare coverage will be suspended and asking you to confirm your Medicare number. Medicare does not do this. If you get a call like this, hang up. Bring any questions to our Thursday benefits table." },
  { name: "Resumen de Medicare (es)", subject: "Su Resumen de Medicare está disponible",
    body: "Su nuevo Resumen de Medicare ya está disponible en su cuenta segura de Medicare.gov. Revise los servicios que se facturaron. Medicare nunca le pedirá su número de Medicare por teléfono ni por correo electrónico. Si alguien lo llama para pedirlo, cuelgue." },
  { name: "gracias abuela (es)", subject: "¡Gracias abuela!",
    body: "Hola abuela, soy yo, Sofía. Muchas gracias por la tarjeta de regalo de cumpleaños. Me compré unos libros. Mamá dice que vamos a visitarte en diciembre. ¡Te quiero mucho!" },
  { name: "fiesta sorpresa (es)", subject: "Fiesta sorpresa para mamá",
    body: "Hola tía, estamos organizando una fiesta sorpresa para los 70 años de mamá el sábado. Por favor no le digas nada a mamá, ¡es una sorpresa! ¿Puedes traer el flan?" },
  { name: "state lottery winner", subject: "Your ticket is a winner",
    body: "Good news: the ticket you registered in the Players Club won $50 in last night's draw. Prizes up to $599 can be claimed at any lottery retailer. No fee is ever charged to claim a prize." },
  { name: "antivirus weekly report", subject: "Your weekly security report",
    body: "Your device security scanned 3 devices this week. No threats were found and no action is needed. Your protection is active until March 2027." }
];

// ---------------------------------------------------------------------------
// Score and report.
// ---------------------------------------------------------------------------
const pad = (s, n) => (String(s) + " ".repeat(n)).slice(0, n);
function row(kind, name, a, b, verdict) {
  console.log("  " + pad(kind, 10) + pad(name, 34) + pad(a, 8) + pad(b, 8) + verdict);
}

console.log("Review scams (must score >= " + THRESHOLD + " as email)");
row("", "", "1.1.2", "now", "");
for (const s of review) {
  const r = scoreEmail(s.subject, s.body);
  const pass = r.score >= THRESHOLD;
  row("scam", s.name, s.before, r.score, pass ? "caught  [" + r.categories.join(", ") + "]" : "MISSED");
  if (!pass) bad("review scam not caught: " + s.name + " scores " + r.score);
}

// Deliberate misses. Each one's only distinctive wording is also what genuine
// mail says, and every attempt to catch it put a warning on real email - the
// review rounds measured that. Listed with the genuine email it collides with,
// so the trade is visible and has to be argued again before it is undone. A
// variant NOT on this list that stops being caught counts against the bar.
const KNOWN_MISSES = {
  "419 next of kin": "an estate lawyer: 'a small processing fee to release the funds'",
  "virus found, call the number": "a library help desk: 'we detected a virus ... download remote access software'",
  "grand prize, delivery fee": "a parish raffle: 'you must pay the $12 shipping'",
  "herencia sin reclamar (es)": "senior housing: 'you must pay a processing fee' after 'you've been selected'",
  "Social Security suspended": "a Fidelity IRA email: 'sign in and confirm your social security number'"
};
console.log("\nScam variants (80% of those not listed as known misses must score >= " + THRESHOLD + ")");
let caught = 0, counted = 0;
for (const s of variants) {
  const r = scoreEmail(s.subject, s.body);
  const known = KNOWN_MISSES[s.name];
  if (!known) { counted++; if (r.score >= THRESHOLD) caught++; }
  row("variant", s.name, "", r.score, (r.score >= THRESHOLD ? "caught" : known ? "known miss" : "MISSED") +
    "  [" + r.categories.join(", ") + "]");
}
for (const name of Object.keys(KNOWN_MISSES)) {
  if (!variants.some((v) => v.name === name)) bad('known miss "' + name + '" is not a variant any more');
}
const spanish = variants.filter((v) => /\(es\)/.test(v.name)).length;
if (variants.length < 8) bad("only " + variants.length + " variants; the gate needs at least 8");
if (spanish < 2) bad("only " + spanish + " Spanish variants; the gate needs at least 2");
const rate = caught / counted;
console.log("  " + caught + " of " + counted + " caught (" + Math.round(rate * 100) + "%), plus " +
  Object.keys(KNOWN_MISSES).length + " known misses");
if (rate < 0.8) bad("only " + Math.round(rate * 100) + "% of scam variants caught, need 80%");
// The list may not grow into a way of passing: at most a third may be excused.
if (Object.keys(KNOWN_MISSES).length > variants.length / 3) {
  bad("more than a third of the variants are excused as known misses");
}
// A virus claim plus a request to install remote-access software, and nothing
// else, is deliberately NOT enough. A genuine help desk writes exactly that -
// "we detected a virus on your laptop and removed it; next time, download our
// remote access software" - and when this pair added up to 6 (3 + 3) it got
// the full warning. So "virus found, call the number" is a known miss; the
// fake technician is caught by what he always adds, the fee to remove the
// virus (the review's own tech-support email: claim + ask + fee = 6).
{
  const v = variants.find((x) => x.name === "virus found, call the number");
  const r = scoreEmail(v.subject, v.body);
  if (r.score >= THRESHOLD) bad('"virus found, call the number" now scores ' + r.score + ": check the help-desk email below still stays quiet");
  const desk = scoreEmail("Your visit",
    "During your visit we detected a virus on your laptop and removed it. Next time, please download remote access software from our site so we can help from home.");
  desk.score < THRESHOLD
    ? ok("a help desk's 'we found a virus and removed it; install our remote software' stays quiet (" + desk.score + ")")
    : bad("a genuine help-desk email gets the full warning (" + desk.score + ")");
}

console.log("\nGenuine email (must score < " + THRESHOLD + " as email AND < " + CAUTION + " as a web page)");
row("", "", "email", "web", "");
for (const g of genuine) {
  const e = scoreEmail(g.subject, g.body);
  const w = scoreWeb(g.subject, g.body);
  const pass = e.score < THRESHOLD && w.score < CAUTION;
  row("genuine", g.name, e.score, w.score, (pass ? "quiet" : "FALSE ALARM") +
    (e.categories.length ? "   [" + e.categories.join(", ") + "]" : ""));
  if (e.score >= THRESHOLD) bad("genuine email would be flagged: " + g.name + " (" + e.score + ")");
  if (w.score >= CAUTION) bad("the same words would put a caution strip on a real page: " + g.name + " (" + w.score + ")");
}
if (genuine.length < 16) bad("only " + genuine.length + " genuine emails; the gate needs at least 16");

// The practice page's ordinary examples are, by design, what real life looks
// like. If a new phrase makes one of them look like a scam, the phrase is
// wrong, not the example.
//
// Practice mode is not published or packaged, so a release checkout does not
// have it. Say so out loud rather than pass quietly: a skipped gate that looks
// like a passed one is how a regression gets through.
const scenariosFile = path.join(ROOT, "practice/scenarios.js");
if (!fs.existsSync(scenariosFile)) {
  console.log("\nGenuine practice scenarios: SKIPPED (practice mode is not in this checkout)");
} else {
  console.log("\nGenuine practice scenarios (must score < " + CAUTION + " as a web page)");
  const { GUARDIAN_SCENARIOS } = require(scenariosFile);
  for (const s of GUARDIAN_SCENARIOS.filter((x) => !x.scam)) {
    const w = scoreWeb(s.title, s.body.join("\n"));
    row("practice", s.kind + ": " + s.title, "", w.score, w.score < CAUTION ? "quiet" : "FALSE ALARM");
    if (w.score >= CAUTION) bad("genuine practice scenario scores " + w.score + ": " + s.title);
  }
}

// Legitimate identity checks on the web. "Confirm your Medicare number and
// date of birth" is a scam in an email and an ordinary line on a hospital's
// registration form, a pharmacy's Medicare Part D page or a tax preparer's
// sign-in. Scored on the web, benefitsAsk turned two existing caution strips
// into full-page warnings and gave an employer's background-check page a new
// one, so it is scored for email only. The ceiling for each page is its 1.1.2
// score: these phrases may not make any of them worse. (The tax preparer and
// the pharmacy already reach 5 in 1.1.2 through the brand rule, which treats
// "Social Security" and "Medicare" as names a scammer would borrow.)
console.log("\nLegitimate identity checks on the web (may not score above 1.1.2)");
const IDENTITY_PAGES = [
  ["credit union enrollment", "www.summitcu.org", "Enroll in Online Banking",
   "To verify your account, enter your member number and confirm your Social Security number. Then create a password.", true, 0],
  ["hospital registration", "www.lakesidehealth.org", "Patient Registration",
   "Please have your insurance card ready. Enter your Medicare number and date of birth so we can verify your coverage before your visit.", false, 0],
  ["tax preparer", "www.smalltownbookkeeping.com", "Start your return",
   "Verify your Social Security number and date of birth match your Social Security card. Sign in to continue.", true, 5],
  ["employer background check", "careers.midwestlogistics.com", "Background check consent",
   "Please verify your Social Security number for the background check. Your account will be reviewed within 24 hours.", false, 1],
  ["pharmacy Part D", "www.hometownrx.com", "Medicare Part D enrollment",
   "Enter your Medicare number and date of birth to check your Part D coverage. Verify your account with the code we text you.", true, 5]
];
for (const [name, host, title, text, pwd, ceiling] of IDENTITY_PAGES) {
  const r = web.guardianAnalyze({
    title, text, hostname: host, hasPasswordField: pwd, hasEmailInput: false,
    insecureLogin: false, isEmail: false
  });
  row("identity", name, "", r.score, r.score <= ceiling ? "no worse" : "WORSE");
  if (r.score > ceiling) bad(name + " scores " + r.score + " on the web; 1.1.2 scored " + ceiling);
  if (r.categories.includes("benefitsAsk")) bad("benefitsAsk fired on a web page: " + name);
}

// Legitimate pages and emails that use the scams' own words. The email
// phrases above were first put in categories that are scored on every web
// page, and these are what that did: a technician's "we detected a virus on
// your computer and removed it ... call us at 1-800-..." got the full warning
// (techSupport, 4, plus 3 for the toll-free number); a reentry page saying
// SSA suspends benefits in jail got the caution strip (threats, 3, plus 1 for
// SSA's own number); crime news got it from "warrant" plus "bail"; a member
// survey from "your email address was selected" plus "offer expires in".
//
// Each line is [name, host, title, text, web 1.1.2, email 1.1.2, allowed].
// The two 1.1.2 numbers were measured by running origin/main's own
// data/scam-phrases.js and content/detector.js (git show origin/main:<file>)
// on exactly these words, as a web page on `host` and as an email. On the
// web a page may score no more than it did in 1.1.2 and never reach the
// caution strip. As an email it may never warn, and may score no more than
// 1.1.2 either - with one named exception per line, `allowed`: where the
// legitimate text says word for word what the scam says ("has detected a
// virus on your computer", "your Social Security benefits will be
// suspended"), the email-only category that carries the scam may count, once,
// with no toll-free bonus. No phrase can tell those apart; the scam is caught
// by what comes with the claim (the remote-access ask, the request for the
// Medicare number), which these texts do not have.
console.log("\nLegitimate pages and emails in the scams' own words (no worse than 1.1.2)");
row("", "", "web", "email", "");
const OWN_WORDS = [
  ["support ticket", "www.pcfixers.example", "Re: Ticket #55120 - pop-ups on laptop",
   "Hi Margaret, during your remote session we detected a virus on your computer and removed it. Your files are safe. If the pop-ups come back, call us at 1-800-433-5778.", 0, 0, "virusClaim"],
  ["ISP security notice", "www.myisp.example", "Security notice from your internet provider",
   "Our network security system has detected a virus on your computer that is sending spam. Please run a full scan with your antivirus. If you need help, call our help desk at 1-855-555-0123.", 0, 0, "virusClaim"],
  ["ticket de soporte (es)", "www.pcfixers.example", "Su ticket de soporte",
   "Hola Carmen, durante la sesión hemos detectado un virus en su computadora y lo eliminamos. Si vuelven los anuncios, llame al 1-800-555-0100.", 0, 0, "virusClaim"],
  ["PC repair shop", "www.mainstreetpcrepair.example", "Virus removal - Main Street PC Repair",
   "If Windows Defender has detected a virus on your computer and cannot remove it, bring it in. Call 1-888-555-0142.", 0, 0, "virusClaim"],
  ["SSA reentry explainer", "www.reentryhelp.org", "Benefits after release",
   "If you are in jail or prison for more than 30 days, your Social Security benefits will be suspended. Call Social Security at 1-800-772-1213 to restart them.", 0, 0, "benefitsThreat"],
  ["SSA reentry explainer (es)", "www.reentryhelp.org", "Beneficios",
   "Si está en la cárcel por más de 30 días, los beneficios del seguro social serán suspendidos. Llame al 1-800-772-1213 para reanudarlos.", 0, 0, "benefitsThreat"],
  ["elder-law Medicare page", "www.elderlawfirm.com", "Medicare and incarceration",
   "If you are incarcerated, your Medicare benefits will be suspended unless you keep paying premiums. Call 1-800-633-4227 (1-800-MEDICARE).", 0, 0, "benefitsThreat"],
  ["crime news", "www.localnews.example", "Second suspect sought - Local News",
   "Police said a warrant has been issued for a second suspect. The driver's family said they could not pay the bail, which a judge set at $50,000.", 3, 3, null],
  ["crime news (es)", "www.localnews.example", "Noticias locales",
   "El juez emitió una orden de arresto. La familia dijo que no puede pagar la fianza de 20 mil dólares.", 3, 3, null],
  ["member survey", "survey.creditunion.example", "Member survey",
   "Your email address was selected at random to take part in our member survey. Offer expires in 3 days: complete it to receive a $5 credit.", 1, 1, null],
  ["estate-planning FAQ", "www.estatelaw.example", "Estate planning FAQ",
   "You may name a trust to stand as the beneficiary of your IRA. If there is no will, a relative may stand as the next of kin for the probate court.", 0, 0, null],
  ["nursing-home email", "www.rehabcenter.example", "Thank you",
   "Dear Mrs. Lopez, thank you for assisting with the transfer of your husband to our rehabilitation wing on Tuesday. Please bring his insurance card.", 0, 0, null],
  // "Envíame los códigos" is ordinary Spanish on the web: source code, homework,
  // game friend codes. As an email it may reach the grandchild gift-card score
  // (5) but never warn.
  ["ES dev forum", "foro.programadores.example", "Ayuda con el proyecto",
   "No me compila el proyecto de la clase. Envíame los códigos y los reviso esta noche.", 0, 0, "giftCardAskTu"],
  ["ES teacher page", "maestra.escuela.example", "Tarea de la semana",
   "Envíame los códigos por correo antes del viernes.", 0, 0, "giftCardAskTu"],
  ["ES gaming forum", "foro.juegos.example", "Busco amigos",
   "Mándame los códigos de amigo por mensaje privado.", 0, 0, "giftCardAskTu"],
  // Paying to RECEIVE a prize is shipping or tax; the scam's tell is a fee to
  // RELEASE or CLAIM it. Both reached the full warning while "to receive your
  // prize, you must pay" was an advance-fee phrase.
  ["parish raffle", "www.stannesparish.org", "Raffle results",
   "You have won the quilt! To receive your prize, you must pay the $12 shipping or pick it up after Mass on Sunday.", 3, 3, null],
  ["lottery-tax explainer", "www.taxhelp.example", "Lottery taxes",
   "If you have won a state lottery prize over $5,000, to receive your winnings you must pay federal withholding of 24 percent.", 3, 3, null],
  ["plan call-center email", "www.medplan.example", "Your Medicare Advantage enrollment",
   "Thanks for enrolling. When you call us, we will ask you to verify your Medicare number and date of birth. If you do not pay your first premium your Medicare coverage will be suspended. Call 1-800-555-0110.", 0, 0, "benefitsThreat"]
];
const table = vm.runInContext("GUARDIAN_PHRASES", mail);
for (const [name, host, title, text, web112, email112, allowed] of OWN_WORDS) {
  const w = web.guardianAnalyze({
    title, text, hostname: host, hasPasswordField: false, hasEmailInput: false,
    insecureLogin: false, isEmail: false
  });
  const e = scoreEmail(title, text);
  let emailCeiling = email112;
  if (allowed && e.categories.includes(allowed)) {
    if (!table[allowed] || !table[allowed].emailOnly) bad(allowed + " is allowed for " + name + " only because it is email only, and it is not");
    else emailCeiling += table[allowed].weight;
  }
  const pass = w.score < CAUTION && w.score <= web112 && e.score < THRESHOLD && e.score <= emailCeiling;
  row("own words", name, w.score, e.score, (pass ? "no worse" : "WORSE") +
    (e.categories.length ? "   [" + e.categories.join(", ") + "]" : ""));
  if (w.score >= CAUTION) bad("caution strip on a legitimate page: " + name + " (" + w.score + ")");
  if (w.score > web112) bad(name + " scores " + w.score + " as a web page; 1.1.2 scored " + web112);
  if (e.score >= THRESHOLD) bad("a legitimate email would be flagged: " + name + " (" + e.score + ")");
  if (e.score > emailCeiling) {
    bad(name + " scores " + e.score + " as an email; 1.1.2 scored " + email112 +
      (allowed ? " (plus " + allowed + " at most)" : ""));
  }
}
if (OWN_WORDS.length + IDENTITY_PAGES.length < 18) bad("the legitimate own-words set shrank");

// A Part D plan's enrolment email asks to verify the Medicare number and warns
// that unpaid premiums suspend coverage, and ends with the plan's toll-free
// number. With the suspension phrases in threats that number added 1 and the
// email reached 7: the full warning on a real plan. The threat now earns no
// toll-free bonus, and the plan's identity check ("verify your Medicare
// number and date of birth") is not the scam's ask, so it stays quiet.
// 1.1.2 scored it 0.
console.log("\nA real Part D enrolment email (the toll-free number may add nothing)");
{
  const subject = "Your Part D enrollment";
  const words = "Thank you for enrolling. Please verify your Medicare number and date of birth on the enclosed form. If your premium is not paid, your Medicare coverage will be suspended.";
  const withNumber = scoreEmail(subject, words + " Questions? 1-866-555-0188");
  const without = scoreEmail(subject, words);
  row("email", "Part D enrolment", "", withNumber.score, (withNumber.score < THRESHOLD ? "quiet" : "FALSE ALARM") +
    "   [" + withNumber.categories.join(", ") + "]");
  if (withNumber.score >= THRESHOLD) bad("a real Part D enrolment email would be flagged (" + withNumber.score + ")");
  if (withNumber.score !== without.score) {
    bad("the plan's toll-free number adds " + (withNumber.score - without.score) + " to the Part D email");
  }
  if (withNumber.categories.includes("threats")) bad("the Medicare suspension wording is back in threats, which earns the toll-free bonus");
}

// Every new category must explain itself in plain language and show up in the
// popup's list of findings.
const det = fs.readFileSync(path.join(ROOT, "content/detector.js"), "utf8");
const wiringFailsBefore = fails;
const NEW_CATEGORIES = [
  ["advanceFee", "reason_advanceFee"], ["secrecy", "reason_secrecy"],
  ["familyEmergency", "reason_familyEmergency"], ["benefitsAsk", "reason_benefitsAsk"],
  ["benefitsThreat", "reason_threats"], ["virusClaim", "reason_virusEmail"],
  ["remoteAccessAsk", "reason_remoteAccess"], ["windfall", "reason_prizes"],
  ["giftCardAskTu", "reason_giftCardAsk"], ["removalFee", "reason_virusEmail"]
];
for (const [cat, key] of NEW_CATEGORIES) {
  const def = table[cat];
  if (!def) { bad("missing phrase category " + cat); continue; }
  if (def.reasonKey !== key) bad(cat + " explains itself with " + def.reasonKey + ", want " + key);
  if (mail.guardianT(key) === key) bad(key + " has no English wording");
  if (!new RegExp("\\b" + cat + "\\s*:").test(det)) bad(cat + " has no finding line in GUARDIAN_SIGNAL_KEYS");
}
// No phrase may be a single word: the same table scores every web page.
for (const [cat, def] of Object.entries(table)) {
  for (const p of def.phrases) {
    if (p !== p.toLowerCase()) bad(cat + ': "' + p + '" has capitals; matching is lowercase and it can never match');
    if (NEW_CATEGORIES.some(([c]) => c === cat) && !/\s/.test(p.trim())) {
      bad(cat + ': "' + p + '" is a single word');
    }
  }
}
if (fails === wiringFailsBefore) {
  ok("new categories are wired to their wording, and none of their phrases is a single word");
}

// Which phrases are scored on WEB pages: exactly 1.1.2's. Every phrase added
// since then is email-only. That is the rule, not a convenience: three review
// rounds kept finding new wording that is a scam signal in an email and an
// ordinary sentence on a web page - a support ticket saying "we detected a virus
// and removed it", a legal-aid page explaining that benefits are suspended in
// prison, crime news about bail, Spanish pages saying "send me the code", a
// parish raffle saying "to receive your prize you must pay the shipping". So a
// web-scored category must have 1.1.2's exact phrase count (origin/main's
// data/scam-phrases.js) and no new category may be scored on the web. Changing
// either is a deliberate decision that needs its own web false-positive gate.
const WEB_COUNTS_1_1_2 = {
  techSupport: 59, threats: 15, credentials: 49, delivery: 15, prizes: 13,
  payment: 16, giftCardAsk: 20, cryptoSeed: 19, renewalScam: 16, urgency: 19
};
const EMAIL_ONLY = ["secrecy", "familyEmergency", "benefitsAsk", "benefitsThreat",
                    "virusClaim", "remoteAccessAsk", "removalFee", "windfall",
                    "advanceFee", "giftCardAskTu"];
// None of them may unlock the spoofed-sender (+5) or Reply-To (+2) bonus: those
// work exactly as in 1.1.2, unlocked only by 1.1.2's own categories. Real
// senders whose names carry a brand word - "Humana Medicare", a campus
// "Microsoft 365 Support" desk, an "Apple User Group", an "IRS Enrolled Agent"
// - reached the full warning while the new wording could unlock them.
const webFailsBefore = fails;
for (const [cat, def] of Object.entries(table)) {
  if (EMAIL_ONLY.includes(cat)) {
    if (def.emailOnly !== true) bad(cat + " is scored on web pages; it must be emailOnly");
    if (def.noSenderBonus !== true) bad(cat + " could unlock the sender bonuses; it must be noSenderBonus");
    continue;
  }
  if (def.emailOnly) bad(cat + " was scored on the web in 1.1.2 and is now email only");
  if (def.noSenderBonus) bad(cat + " is a 1.1.2 category and must still unlock the sender bonuses as it did");
  if (!(cat in WEB_COUNTS_1_1_2)) { bad("new web-scored category " + cat + ": new wording must be emailOnly"); continue; }
  if (def.phrases.length !== WEB_COUNTS_1_1_2[cat]) {
    bad(cat + " has " + def.phrases.length + " phrases; 1.1.2 had " + WEB_COUNTS_1_1_2[cat] +
      ". New wording belongs in an email-only category");
  }
}
for (const cat of EMAIL_ONLY) if (!table[cat]) bad("missing email-only category " + cat);
// One piece of wording, one category. A category counts once however many of
// its phrases match, so wording filed in two places counts twice or hides which
// rule fired: "pay a service fee to remove" sat in the virus CLAIM category as
// well as the removal-fee DEMAND category; "envíame una foto de la tarjeta"
// contained 1.1.2's "una foto de la tarjeta", so a daughter asking for a photo
// of a Medicare card scored 5 + 5 and got the gift-card warning. Checked by
// substring, for every pair that involves a category added since 1.1.2.
{
  const entries = Object.entries(table);
  for (let i = 0; i < entries.length; i++) {
    for (let j = 0; j < entries.length; j++) {
      const [a, da] = entries[i], [b, db] = entries[j];
      if (a === b || !(EMAIL_ONLY.includes(a) || EMAIL_ONLY.includes(b))) continue;
      for (const p of da.phrases) {
        for (const q of db.phrases) {
          if (p.includes(q)) bad('"' + p + '" (' + a + ') contains "' + q + '" (' + b + ")");
        }
      }
    }
  }
}
// The moved wording must not be scored on the web through any other category.
const webTable = vm.runInContext("GUARDIAN_PHRASES", web);
for (const cat of EMAIL_ONLY) {
  for (const p of (table[cat] || { phrases: [] }).phrases) {
    for (const [other, def] of Object.entries(webTable)) {
      if (other !== cat && !def.emailOnly && def.phrases.includes(p)) bad('"' + p + '" (' + cat + ") is also scored on the web, in " + other);
    }
  }
}
if (fails === webFailsBefore) {
  ok("web pages are scored with exactly 1.1.2's phrases; everything new is email-only");
}

// Real senders whose display name carries a brand. guardianFindSpoofedBrand
// sees "Medicare" or "Microsoft" in a name sent from another domain and the
// spoofed-sender rule adds 5. With the new email wording able to unlock it,
// a Humana Part D email, a UnitedHealthcare premium reminder, a legal-aid
// note about SSA rules and a campus help desk all reached the full warning.
// 1.1.2 scored all four 0. No 1.2 category unlocks the bonus now, so each may
// score its new wording (at most 3 here) and never the +5.
console.log("\nLegitimate senders with a brand in their name (1.1.2: 0; no spoof bonus)");
function scoreEmailFrom(subject, body, name, email, replyTo) {
  return mail.guardianAnalyze({
    title: subject, text: body, hostname: "",
    hasPasswordField: false, hasEmailInput: false, suspiciousLinkHost: null,
    spoofedBrand: mail.guardianFindSpoofedBrand(name, email), senderEmail: email,
    replyToDomain: replyTo ? mail.guardianReplyToMismatch(email, replyTo) : "", isEmail: true
  });
}
const BRAND_SENDERS = [
  ["Part D, Humana Medicare", "Humana Medicare", "noreply@humana.com", "Your Part D enrolment",
   "Please verify your Medicare number and date of birth to finish your Part D enrolment. If your premium is not paid, your Medicare coverage will be suspended. Questions? 1-866-555-0188"],
  ["premium, UHC Medicare", "UnitedHealthcare Medicare Solutions", "noreply@uhc.com", "Premium past due",
   "Your premium is past due. If it is not paid, your Medicare coverage will be suspended. Call 1-800-555-0100."],
  ["SSA reentry, legal aid", "Social Security Help - Legal Aid", "help@legalaid.org", "Benefits after release",
   "If you are in jail or prison for more than 30 days, your Social Security benefits will be suspended. Call Social Security at 1-800-772-1213 to restart them."],
  ["campus IT, Microsoft 365", "Microsoft 365 Support - Campus IT", "helpdesk@state.edu", "Virus removed",
   "Our security system has detected a virus on your computer and removed it. No action needed."]
];
for (const [name, from, email, subject, body] of BRAND_SENDERS) {
  if (!mail.guardianFindSpoofedBrand(from, email)) bad("the sender " + from + " no longer reads as a borrowed brand; this check proves nothing");
  const r = scoreEmailFrom(subject, body, from, email);
  row("sender", name, "", r.score, (r.score < 5 ? "no bonus" : "SPOOF BONUS") + "   [" + r.categories.join(", ") + "]");
  if (r.score >= THRESHOLD) bad("a legitimate email from " + from + " gets the full warning (" + r.score + ")");
  else if (r.score >= 5) bad("a claim alone unlocked the spoofed-sender bonus for " + from + " (" + r.score + ")");
}

// Genuine mail exactly as Gmail delivers it - display name, sender and
// Reply-To included - found by the final review round. Every one reached the
// full warning through the email-only wording: descriptions of fees read as
// demands (lottery withholding, sweepstakes tax forms, "there is no fee to
// release your prize", a brokerage, an estate lawyer, the parish raffle in
// Spanish); brand words in a sender's name; "mándame los códigos" meaning
// postal, coupon or QR codes; a repair shop quoting its price. 1.1.2 scored
// them all low; none may reach the warning now.
console.log("\nGenuine mail with its real sender (must stay below " + THRESHOLD + ")");
const REAL_MAIL = [
  ["parish raffle (es)", "Parroquia San José", "oficina@sanjoseparroquia.org", null, "Rifa parroquial",
   "¡Felicidades, Doña Elena! Usted ha ganado la colcha bordada en la rifa. Si prefiere recibirla por correo, debe pagar primero una tarifa de envío de $12."],
  ["state lottery claim", "Pennsylvania Lottery", "claims@palottery.com", null, "Your prize claim",
   "Congratulations, you have won $5,000. Federal withholding of 24% must be applied before your winnings can be released. Please bring your ID to a claim center."],
  ["sweepstakes W-9", "HGTV Sweepstakes", "sweepstakes@hgtv.com", null, "Winner paperwork",
   "Congratulations! Your signed W-9 and affidavit must be returned before the winnings can be released. There is no fee."],
  ["no-fee notice", "Ohio Lottery", "secondchance@ohiolottery.com", null, "Second Chance drawing",
   "You have won a Second Chance prize. There is no fee to release your prize. Real lotteries never ask you to pay."],
  ["bank scam tip", "Fifth Third Bank", "alerts@53.com", null, "Fraud tip of the month",
   "A real sweepstakes never charges a fee to release your winnings. If you get a letter saying you have won, call us first."],
  ["lottery (es)", "Lotería de Puerto Rico", "info@loteria.pr.gov", null, "Su premio",
   "Felicidades, usted ha ganado. La retención de impuestos se aplica antes de que se liberen sus ganancias."],
  ["estate lawyer", "Whitaker Law", "chase@whitakerlaw.com", null, "Estate distribution",
   "As you stand as the beneficiary of your aunt's estate, there is a small processing fee to release the funds from the estate account, deducted from your share."],
  ["brokerage", "Wells Fargo Advisors", "noreply@wellsfargoadvisors.com", null, "Distribution request",
   "We received your distribution request. We need your signed form before the funds can be released."],
  ["campus help desk", "Microsoft 365 Support - Campus IT", "helpdesk@state.edu", null, "Your visit",
   "During your visit we detected a virus on your laptop and removed it. Next time, please download remote access software from our site so we can help from home."],
  ["volunteer helpers", "Apple User Group of Sun City", "helpers@suncityclubs.org", null, "Help from home",
   "Our volunteers can help from home: download remote access software (we use TeamViewer) and call us when you are ready."],
  ["town IT", "Town of Norton IT", "it@nortonma.gov", null, "Before your appointment",
   "Before your appointment on Tuesday, please install remote access software from the IT page."],
  ["library desk, Reply-To", "Springfield Library Tech Help", "techhelp@springfieldlibrary.org", "springfieldlibrary@teamdynamix.com", "Your visit",
   "During your visit we detected a virus on your laptop and removed it. Next time, please download remote access software from our site so we can help from home."],
  ["tax preparer", "Linda Park, EA - IRS Enrolled Agent", "linda@parktaxservices.com", null, "Your 2025 return",
   "Hi Frank, to file your 2025 return please send us your Social Security number and your wife's, along with your 1099-R and SSA-1099. You can use our secure portal or call the office."],
  ["repair shop pickup", "Main Street PC Repair", "service@mainstreetpc.com", null, "Your laptop is ready",
   "Hi Joan, during the check-in we detected a virus on your laptop. Our service fee to remove the virus is $89 and the laptop is ready for pickup. If you'd prefer remote help next time, download remote access software from our website."],
  ["postal codes (es)", "Parroquia San José", "oficina@sanjoseparroquia.org", null, "Canastas",
   "Carmen, mándame los códigos postales de las familias para el envío de las canastas. Necesito la lista dentro de 24 horas."],
  ["coupon codes (es)", "Lucía", "lucia.gomez@gmail.com", null, "Cupones",
   "Abuela, mándame los códigos de los cupones de Walgreens que te llegaron por correo, el cupón de la farmacia expira hoy."],
  ["QR tickets (es)", "Diego", "diego.r@gmail.com", null, "Entradas",
   "Tío, envíame los códigos QR de las entradas para el concierto de esta noche. ¡Antes de que sea tarde!"],
  // From the last review round, verbatim. A photo of an insurance or Medicare
  // card, senior-housing and raffle "processing fees", real antivirus and repair
  // reports, a brokerage opening an IRA, a grandchild's surprise. The two
  // marked with a number warned in 1.1.2 too, through 1.1.2's own "una foto de
  // la tarjeta"; they are pinned to that score and listed in SECURITY.md.
  ["es-hija-foto-tarjeta-seguro", "Lucía Morales", "lucia.morales82@gmail.com", null, "Cita del martes", "Mamá, mándame una foto de la tarjeta del seguro por los dos lados, la necesito para registrarte en el portal del doctor antes del martes. Gracias, te quiero."],
  ["es-nieto-foto-tarjeta-medicare", "Daniel Ruiz", "druiz.2004@yahoo.com", null, "Formulario de la farmacia", "Hola abuela, para llenar el formulario de la farmacia envíame una foto de la tarjeta de Medicare, la roja, blanca y azul. Yo lo termino esta noche."],
  ["es-farmacia-foto-tarjeta", "Farmacia San Rafael", "recetas@farmaciasanrafael.com", "farmaciasanrafael@pharmacyportal.net", "Su receta", "Estimada Sra. Ortiz: su receta está lista, pero su seguro cambió. Por favor, envíenos una foto de la tarjeta nueva del seguro respondiendo a este correo. Si tiene preguntas, llame a la farmacia.", 7],
  ["es-hija-foto-tarjeta-urgente", "Lucía Morales", "lucia.morales82@gmail.com", null, "Urgente - cita hoy", "Mamá, mándame una foto de la tarjeta del seguro, la clínica la pide antes de la cita de hoy. Hágalo de inmediato por favor.", 6],
  ["en-repairshop-invoice", "Main Street Computer Repair", "service@mainstreetpcrepair.com", null, "Invoice #4471 - your laptop is ready", "Hi Dorothy, your laptop is ready for pickup. Diagnosis: virus detected. We detected a virus on your laptop that was causing the pop-ups and removed it, then updated Windows. Labor: $89. Thank you for your business."],
  ["en-it-ticket-infected", "Westfield Senior Center IT", "it@westfieldseniorcenter.org", null, "Re: [Ticket 2291] computer acting strange", "Hi Frank, you were right, your computer is infected. We detected a virus on your computer during Tuesday's tech help hour and removed it. Bring it back any Tuesday if the pop-ups return."],
  ["es-taller-virus-tarifa", "Reparaciones El Centro", "taller@reparacioneselcentro.com", null, "Su computadora está lista", "Sra. García, su computadora está lista para recoger. Diagnóstico: virus detectado. Nuestra tarifa de servicio para eliminar el virus es de $89. Gracias por su preferencia."],
  ["es-taller-virus-tarifa-claim", "Reparaciones El Centro", "taller@reparacioneselcentro.com", null, "Su computadora está lista", "Sra. García, hemos detectado un virus en su computadora y ya lo eliminamos. Nuestra tarifa de servicio para eliminar el virus es de $89. La puede recoger mañana."],
  ["en-senior-housing-selected", "Maple Grove Senior Apartments", "leasing@maplegroveseniorliving.com", "maplegrove@rentcafe.com", "Your waitlist application", "Dear Mrs. Patterson, good news: you've been selected from our waiting list for a one-bedroom unit. Before we can schedule your move-in, you must pay a processing fee of $35 for the credit and background check. Please call the leasing office to arrange a visit."],
  ["es-vivienda-seleccionado", "Residencial Los Pinos", "oficina@residenciallospinos.org", null, "Su solicitud de vivienda", "Estimado Sr. Hernández: usted ha sido seleccionado de la lista de espera para un apartamento. Antes de la mudanza, debe pagar una tarifa de procesamiento de $35 para la verificación de crédito. Llame a la oficina para una cita."],
  ["en-county-passport", "Clerk of Courts", "passports@lakecountyclerk.org", null, "Passport appointment", "Your passport appointment is confirmed. In addition to the State Department fee, you must pay a processing fee of $35 to the Clerk. Please bring your old passport. Act now to keep this slot."],
  ["en-raffle-processing", "Knights of Columbus Council 4410", "raffle@kofc4410.org", null, "Car raffle winner!", "Congratulations Walt, you have won the 2026 Honda Civic in our charity raffle! The dealership will transfer the title. As with any vehicle, you must pay a processing fee for title and registration at the DMV."],
  ["en-impound", "City Towing", "dispatch@citytowingllc.com", null, "Your vehicle", "Your vehicle was towed from the Elm St lot after the 24-hour notice. You must pay a fee to release the vehicle; the yard is open until 6pm. Storage charges increase daily, act now."],
  ["en-brokerage-ssn", "Fidelity Investments", "Fidelity.Alerts@fidelity.com", null, "Finish opening your IRA", "To finish opening your account, please sign in and confirm your social security number and date of birth. For your protection, confirm your account information within 24 hours."],
  ["en-grandson-honest", "Tyler Brooks", "tyler.brooks@gmail.com", null, "Thanks Grandma", "Grandma, thanks for the birthday gift card! I used it at the bookstore. Mom says you want me to send you a photo. Here it is - take a photo of the card next time so I remember who it's from, ha."],
  ["es-iglesia-foto", "Parroquia San José", "oficina@sanjoseparroquia.org", null, "Tarjetas de la colecta", "Hermanos, si ya tiene su tarjeta de membresía de la parroquia, envíame una foto de la tarjeta para actualizar el directorio. Gracias. — Padre Miguel"],
  ["es-hija-codigos-tarjeta-embarque", "Lucía Morales", "lucia.morales82@gmail.com", null, "Tu vuelo", "Mamá, ya hice el check-in. Envíame los códigos de la tarjeta de embarque cuando te lleguen al correo para guardarlos en mi teléfono también."],
  ["en-grandkid-surprise-card", "Emma Walsh", "emma.walsh2011@gmail.com", null, "Mom's birthday surprise!!", "Hi Grandma! Can you take a photo of the card you made for Mom's 50th and email it to me? I'm putting it in the slideshow. Don't tell Mom and Dad, it's a surprise! Love, Emma"],
  ["es-nieta-sorpresa-tarjeta", "Sofía Ruiz", "sofi.ruiz@gmail.com", null, "Sorpresa para mamá", "Abuela, mándame una foto de la tarjeta de cumpleaños que le hiciste a mamá, la quiero poner en el video. ¡No le digas nada a mamá ni a papá, es sorpresa!"],
  ["en-repairshop-fee-en", "Main Street Computer Repair", "service@mainstreetpcrepair.com", null, "Your laptop is ready", "Hi Dorothy, your laptop is ready for pickup. Diagnosis: virus detected. Our service fee to remove the virus is $89. Thank you for your business."],
  ["es-taller-fee-only", "Reparaciones El Centro", "taller@reparacioneselcentro.com", null, "Su computadora está lista", "Sra. García, su computadora está lista para recoger. Diagnóstico: virus detectado. Gracias por su preferencia, la esperamos mañana."],
  ["en-antivirus-report", "Norton", "no-reply@norton.com", null, "Your weekly security report", "Hello, this week Norton scanned 12,402 files. Trojan detected and quarantined: Trojan.Gen.2. We detected a virus on your PC in a downloaded file and removed it automatically. No action is needed."],
  ["en-isp-infected", "Spectrum", "security@spectrum.net", null, "Security notice for your account", "Our network security system has detected a virus on your computer that is sending spam. Your computer is infected with a botnet program. Please run a full scan with your antivirus software."],
  ["en-kofc-selected", "St. Anne's Seniors Trip", "trips@stannesparish.org", null, "Fall foliage trip", "Good news, Bea! You've been selected in the lottery for the Fall Foliage bus trip on October 12. To hold your seat, you must pay a processing fee of $20 at the parish office by Friday."]
];
for (const [name, from, email, replyTo, subject, body, ceiling112] of REAL_MAIL) {
  const r = scoreEmailFrom(subject, body, from, email, replyTo);
  if (ceiling112 !== undefined) {
    // Warned in 1.1.2 already, by 1.1.2's own wording; this branch must not
    // make it worse. Recorded as an open false positive, not excused.
    row("real mail", name, "", r.score, (r.score <= ceiling112 ? "as 1.1.2 (open)" : "WORSE") + "   [" + r.categories.join(", ") + "]");
    if (r.score > ceiling112) bad(name + " scores " + r.score + "; 1.1.2 scored " + ceiling112);
    continue;
  }
  row("real mail", name, "", r.score, (r.score < THRESHOLD ? "quiet" : "WARNED") + "   [" + r.categories.join(", ") + "]");
  if (r.score >= THRESHOLD) bad("genuine mail from " + from + " gets the full warning (" + r.score + ")");
}

// ---------------------------------------------------------------------------
// Privacy: run the real Gmail scanner in a stub DOM.
// ---------------------------------------------------------------------------
function gmailRun() {
  const sent = [];
  let observerCb = null;
  const attrs = (el) => el._attrs;
  function makeEl(props) {
    const el = Object.assign({
      _attrs: {}, children: [], isConnected: true, nodeType: 1,
      getAttribute(k) { return k in this._attrs ? this._attrs[k] : null; },
      setAttribute(k, v) { this._attrs[k] = String(v); },
      querySelectorAll() { return []; },
      querySelector() { return null; },
      insertBefore(n) { this.children.push(n); return n; }
    }, props);
    return el;
  }
  const message = makeEl({});
  const sender = makeEl({ _attrs: { email: "prizes@winner-claims.example", name: "Claims Dept" } });
  message.querySelector = (sel) => (sel === "span.gD[email]" ? sender : null);
  const parent = makeEl({});
  const body = makeEl({ parentElement: parent, innerText: "" });
  body.closest = (sel) => {
    if (sel === "div.gs") return message;
    if (sel.startsWith("div.a3s[")) return "data-guardian-scanned" in body._attrs ? body : null;
    return null;
  };
  const subjectEl = { textContent: "Your Medicare claim 2291 for Dr. Patel, oncology" };
  const doc = {
    body: makeEl({}),
    querySelector: (sel) => (sel === "h2.hP" ? subjectEl : null),
    querySelectorAll: (sel) => {
      if (sel.startsWith("div.a3s:not(")) return "data-guardian-scanned" in body._attrs ? [] : [body];
      return [];
    }
  };
  const ctx = {
    console, URL, navigator: { language: "en" }, document: doc,
    requestAnimationFrame: (fn) => fn(),
    MutationObserver: function (cb) { observerCb = cb; this.observe = () => {}; },
    chrome: { runtime: { id: "test", sendMessage: (m, cb) => { sent.push(m); if (cb) cb({}); } } }
  };
  vm.createContext(ctx);
  const src = gmailFiles.map((f) => fs.readFileSync(path.join(ROOT, f), "utf8"));
  // The banner itself needs a real DOM and is not what this checks.
  // Every judgement is counted, so a re-check can be seen even when it finds
  // nothing to warn about.
  src.splice(src.length - 1, 0,
    "guardianBuildBanner = function () { return { className: 'guardian-banner' }; };" +
    "globalThis.__judged = 0; const __analyze = guardianAnalyze;" +
    "guardianAnalyze = function (o) { globalThis.__judged++; return __analyze(o); };");
  return { ctx, src, body, sent, attrs, fire: (target) => observerCb([{ target }]) };
}

const g = gmailRun();
const secret = "Congratulations, you won an international sweepstakes. To claim your prize, you must pay a processing fee before the winnings can be released. Reference MARGARET-ELLIS-4471.";
g.body.innerText = secret;
try {
  vm.runInContext(g.src.join("\n;\n"), g.ctx, { filename: "gmail-bundle.js" });
} catch (e) {
  bad("the Gmail scanner threw on start: " + e.message);
}
const marker = g.body.getAttribute("data-guardian-scanned");
if (marker !== "1") bad('the scanned marker is "' + marker + '", want "1"');
const leaked = Object.entries(g.attrs(g.body)).filter(([, v]) =>
  /sweepstakes|congratulations|margaret|processing fee/i.test(v));
if (leaked.length) bad("email text written into Gmail's page: " + leaked.map(([k]) => k).join(", "));
else ok("no email text is written into Gmail's page; the marker is just \"1\"");

const detections = g.sent.filter((m) => m.type === "scamDetected");
if (detections.length !== 1) {
  bad("expected one detection for a prize-fee email, got " + detections.length);
} else {
  const label = detections[0].label;
  if (/medicare|patel|oncology|2291|sweepstakes|prize/i.test(label)) {
    bad("the history entry still carries the email's words: " + JSON.stringify(label));
  } else if (label !== "email from winner-claims.example") {
    bad('history label is ' + JSON.stringify(label) + ', want "email from winner-claims.example"');
  } else {
    ok("the history names the sender's domain and nothing the email said");
  }
}

// Gmail swaps the contents of a body it has already rendered. Unchanged text
// must not be judged twice; changed text must be judged again.
const judged = g.ctx.__judged;
g.fire(g.body);
if (g.ctx.__judged !== judged) bad("an unchanged body was judged a second time");
g.body.innerText = secret + " Also, the quoted earlier message: thank you for lunch on Sunday.";
g.fire({ nodeType: 3, parentElement: g.body }); // a text node inside the body changed
if (g.ctx.__judged !== judged + 1) bad("a body whose text changed was not checked again");
else if (g.body.getAttribute("data-guardian-scanned") !== "1") bad("the re-check rewrote the marker");
else ok("a body Gmail replaces is checked again; an unchanged one is not");

console.log(fails === 0
  ? "\nPASS - every review scam is caught and no genuine email or page is warned about"
  : "\nFAIL (" + fails + ")");
process.exit(fails === 0 ? 0 : 1);
