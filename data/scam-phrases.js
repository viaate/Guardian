// Weighted scam phrase lists, grouped by category. All matching is done
// lowercase against page/email text. Weights are per CATEGORY (a category
// counts once no matter how many of its phrases match) so a wall of scam
// text does not need to be longer to score higher than a short one.
// Each category's reasonKey maps to a plain-language explanation in
// data/strings.js (English and Spanish).
// Phrases are bilingual: Spanish scam pages and emails target Spanish-
// speaking seniors with the same tricks, so both languages live in the
// same category and score identically.

const GUARDIAN_PHRASES = {
  techSupport: {
    weight: 4,
    reasonKey: "reason_techSupport",
    phrases: [
      "your computer has been locked",
      "your computer is infected",
      "your computer has been infected",
      "your device has been compromised",
      "your pc is infected",
      "windows defender security warning",
      "windows defender alert",
      "microsoft security alert",
      "apple security alert",
      "call microsoft support",
      "call apple support",
      "call windows support",
      "contact microsoft certified",
      "do not close this window",
      "do not shut down or restart",
      "do not ignore this critical alert",
      "your data is at risk",
      "viruses have been detected",
      "virus detected",
      "trojan detected",
      "spyware detected",
      "trojan_spyware",
      "error code 0x",
      "your ip address has been compromised",
      "your bank details and passwords are at risk",
      "windows has been blocked",
      "call now to fix",
      "toll free helpline",
      "certified technician",
      // Spanish
      "su computadora ha sido bloqueada",
      "su computadora está infectada",
      "su equipo ha sido infectado",
      "se han detectado virus",
      "virus detectado",
      "alerta de seguridad de microsoft",
      "alerta de seguridad de windows",
      "llame a soporte técnico",
      "no cierre esta ventana",
      "sus datos están en riesgo",
      // German
      "ihr computer wurde gesperrt",
      "ihr computer ist infiziert",
      "virus gefunden",
      "rufen sie den support an",
      "schließen sie dieses fenster nicht",
      // French
      "votre ordinateur a été bloqué",
      "votre ordinateur est infecté",
      "virus détecté",
      "appelez le support",
      "ne fermez pas cette fenêtre",
      // Italian
      "il tuo computer è stato bloccato",
      "il tuo computer è infetto",
      "virus rilevato",
      "chiama il supporto",
      "non chiudere questa finestra",
      // Portuguese
      "seu computador foi bloqueado",
      "seu computador está infectado",
      "vírus detectado",
      "ligue para o suporte",
      "não feche esta janela"
    ]
  },

  // "We detected a virus on your computer" as it arrives by EMAIL. Not in
  // techSupport, on purpose: techSupport is scored on every web page and earns
  // +3 next to any toll-free number, and these exact words are also what a
  // real technician writes after a remote session ("we detected a virus on
  // your computer and removed it ... call us at 1-800-..."), what an ISP's
  // security notice says, and what a PC repair shop's page says ("if Windows
  // Defender has detected a virus on your computer, bring it in"). In
  // techSupport each of those reached 7: the full warning.
  //
  // Here the claim earns no toll-free bonus and is not scored on web pages at
  // all. Weight 3 and remoteAccessAsk 3 make the claim and the ask a pair:
  // either one alone stays at 3, which is quiet even with a Reply-To mismatch
  // (+2); the claim WITH the remote-access ask reaches 6, which is the scam.
  virusClaim: {
    weight: 2,
    reasonKey: "reason_techSupport",
    emailOnly: true,
    claimOnly: true,
    phrases: [
      "we detected a virus on your",
      "we have detected a virus on your",
      "we've detected a virus on your",
      "we detected viruses on your",
      "has detected a virus on your computer",
      // The fake technician's call to action and his bill for removing the
      // virus he invented. Email only: a repair shop's page charges "a service
      // fee to remove the virus" too, and a help desk page says "call
      // technical support immediately" next to its own toll-free number.
      "call technical support immediately",
      "pay a service fee to remove",
      "service fee to remove the infection",
      "service fee to remove the virus",
      // Spanish
      "hemos detectado un virus en su",
      "detectamos un virus en su",
      "ha detectado un virus en su computadora",
      "tarifa de servicio para eliminar"
    ]
  },

  // Being asked to install remote-control software. The tech-support scam
  // cannot work without it. A library help desk or a real IT department asks
  // for it too, which is why it is email only and, alone, stays quiet (see
  // virusClaim for how the two add up).
  remoteAccessAsk: {
    weight: 2,
    reasonKey: "reason_remoteAccess",
    emailOnly: true,
    phrases: [
      "install remote access software",
      "download remote access software",
      // Spanish
      "instalar un programa de acceso remoto",
      "instale un programa de acceso remoto",
      "descargar un programa de acceso remoto",
      "descargue un programa de acceso remoto"
    ]
  },

  // Paying to have the "virus" removed: what turns the tech-support claim into
  // the scam. The claim and the remote-access request on their own (2 + 2) stay
  // quiet, because a genuine help desk writes exactly that - "we detected a
  // virus on your laptop and removed it; next time, download our remote access
  // software" - and at 3 + 3 it got the full warning. The fake technician
  // always wants paying; the library help desk did not.
  removalFee: {
    weight: 2,
    reasonKey: "reason_techSupport",
    emailOnly: true,
    phrases: [
      "pay a service fee to remove",
      "pay a fee to remove the virus",
      "pay a fee to remove the infection",
      "service fee to remove the infection",
      "service fee to remove the virus",
      "pague una tarifa para eliminar el virus",
      "pagar una tarifa de servicio para eliminar"
    ]
  },

  threats: {
    weight: 3,
    reasonKey: "reason_threats",
    phrases: [
      "warrant for your arrest",
      "warrant has been issued",
      "legal action will be taken",
      "you will be arrested",
      "your social security number has been suspended",
      "your ssn has been suspended",
      "suspicious activity on your social security",
      "final notice before legal proceedings",
      "law enforcement has been notified",
      "your benefits will be terminated",
      // Spanish
      "orden de arresto",
      "se tomarán acciones legales",
      "será arrestado",
      "su número de seguro social ha sido suspendido",
      "sus beneficios serán cancelados"
    ]
  },

  credentials: {
    weight: 2,
    reasonKey: "reason_credentials",
    phrases: [
      "verify your account immediately",
      "confirm your account information",
      "your account has been suspended",
      "your account has been locked",
      "your account will be closed",
      "unusual activity in your account",
      "unusual sign-in activity",
      "confirm your password",
      "update your payment information",
      "re-enter your billing information",
      "validate your account",
      "your account access has been limited",
      "change your password immediately",
      "change of password required",
      "password change required",
      "reset your password immediately",
      "password required immediately",
      "security breach",
      // Spanish
      "verifique su cuenta inmediatamente",
      "verifique su cuenta de inmediato",
      "su cuenta ha sido suspendida",
      "su cuenta ha sido bloqueada",
      "su cuenta será cerrada",
      "actividad inusual en su cuenta",
      "confirme su contraseña",
      "actualice su información de pago",
      "cambie su contraseña inmediatamente",
      // German
      "bestätigen sie ihr konto",
      "ihr konto wurde gesperrt",
      "ungewöhnliche aktivität in ihrem konto",
      "aktualisieren sie ihre zahlungsinformationen",
      // French
      "vérifiez votre compte immédiatement",
      "votre compte a été suspendu",
      "activité inhabituelle sur votre compte",
      "mettez à jour vos informations de paiement",
      // Italian
      "verifica il tuo account",
      "il tuo account è stato sospeso",
      "attività insolita sul tuo account",
      "aggiorna le tue informazioni di pagamento",
      // Spanish online-banking login prompts
      "ingrese su clave",
      "usuario y contraseña",
      "clave de acceso",
      "número de tarjeta",
      "banca en línea",
      "sucursal virtual",
      // Portuguese
      "verifique sua conta imediatamente",
      "sua conta foi suspensa",
      "atividade incomum na sua conta",
      "atualize suas informações de pagamento"
    ]
  },

  delivery: {
    weight: 2,
    reasonKey: "reason_delivery",
    phrases: [
      "your package could not be delivered",
      "your package is on hold",
      "delivery attempt failed",
      "unpaid customs fee",
      "pay a small fee to release",
      "redelivery fee",
      "schedule your redelivery",
      "shipping fee is required",
      "your parcel has been suspended",
      // Spanish
      "su paquete no pudo ser entregado",
      "su paquete está retenido",
      "el intento de entrega falló",
      "tarifa de reenvío",
      "pague una pequeña tarifa",
      "su paquete ha sido suspendido"
    ]
  },

  // Pay first, then the money arrives: the inheritance, lottery and prize
  // scams. Every phrase ties a FEE to RELEASING winnings, a prize or an
  // inheritance, because that pairing is the whole trick and nothing honest
  // says it. The words on their own are everywhere: "processing fee" is on
  // every passport and visa page, "fees must be paid in advance" on every
  // evening class, "before we can release your winnings" in a real contest
  // email waiting for a tax form, "there is no fee to claim your property"
  // in a real unclaimed-property notice. None of those match.
  //
  // Weight 3, not 4: one of these quoted on its own in a credit union's
  // "this is not real, delete it" tip would otherwise reach the caution strip
  // (4), and the teaching-page cap only reaches scores of 6 and up. The real
  // scam always comes with the windfall too (prizes or, in email, windfall:
  // 3), which makes 6.
  //
  // Placed before prizes so that when both match at the same weight, this is
  // the explanation shown: "you were asked for a fee" is what settles it.
  advanceFee: {
    weight: 3,
    reasonKey: "reason_advanceFee",
    // Email only: on a web page it stacked with prizes' "you have won" and put
    // the full warning on a parish raffle results page ("to receive your prize,
    // you must pay the $12 shipping") and a lottery-tax explainer.
    emailOnly: true,
    // Only the scam's own voice, talking to the reader. A fraud newsletter
    // PARAPHRASES the scam - "they claim you won but must pay a fee to release
    // your prize" - and "fee to release your prize" matched that newsletter
    // and put a caution strip on it. "To claim your prize, you must pay" is
    // the instruction itself.
    phrases: [
      "paid in advance before the funds",
      "to release your winnings, you must pay",
      "to release your winnings you must pay",
      "to claim your prize, you must pay",
      "to claim your prize you must pay",
      // Spanish
      "para liberar sus ganancias, debe pagar",
      "para liberar sus ganancias debe pagar",
      "para reclamar su premio, debe pagar",
      "para reclamar su premio debe pagar",
      // "To receive your prize, you must pay" is gone: a parish raffle email
      // ("...the $12 shipping") and a lottery-tax explainer ("...federal
      // withholding") said exactly that and got the full warning. The scam's
      // tell is a fee to RELEASE or CLAIM money, not paying to receive it.
      "before the winnings can be released",
      "before the funds can be released",
      "before your winnings can be released",
      "antes de que se liberen los fondos",
      "antes de que se liberen sus ganancias",
      // A fee to release the money, the advance-fee scam's own words. Taken out
      // once because a bank newsletter PAGE paraphrasing the scam got a caution
      // strip; this category is now email-only, where an article like that also
      // carries the advice wording that caps it.
      "fee to release the funds",
      "fee to release your inheritance",
      "fee to release your winnings",
      "fee to release your prize",
      "tarifa para liberar los fondos",
      "tarifa para liberar su herencia",
      "debe pagar primero una tarifa",
    ]
  },

  prizes: {
    weight: 3,
    reasonKey: "reason_prizes",
    phrases: [
      "you have won",
      "you've been selected",
      "congratulations you are today's lucky visitor",
      "claim your prize",
      "claim your reward",
      "you are the 1000000th visitor",
      "loyalty reward",
      "answer a few questions to claim",
      // Spanish
      "usted ha ganado",
      "ha sido seleccionado",
      "reclame su premio",
      "tarjeta de regalo gratis",
      "felicidades, usted es el visitante"
    ]
  },

  // The windfall that comes before the fee: money from a stranger's estate,
  // or a lottery nobody entered. Kept out of prizes, which is scored on every
  // web page: these words are also how an estate-planning page, a nursing
  // home and a news story talk, and in prizes they gave those pages 3 points
  // and a member survey ("your email address was selected at random ...
  // offer expires in 3 days") the caution strip.
  //
  // Email only, and only the stranger's offer: "you stand as the next of
  // kin", not "a relative may stand as the next of kin"; "a share for
  // assisting", not "thank you for assisting with the transfer of your
  // husband". "Your email address was selected" is gone altogether - every
  // survey invitation says it, and the lottery scam that uses it is caught by
  // its fee. "Your share of the inheritance" was never here: that is how a
  // real probate lawyer writes.
  windfall: {
    weight: 3,
    reasonKey: "reason_prizes",
    emailOnly: true,
    claimOnly: true,
    phrases: [
      "unclaimed inheritance",
      "share for assisting",
      "you stand as the next of kin",
      "you stand as the beneficiary",
      "won an international sweepstakes",
      "won an international lottery",
      // Spanish
      "herencia sin reclamar",
      "ganó un sorteo internacional",
      "si nos ayuda con la transferencia"
    ]
  },

  payment: {
    weight: 3,
    reasonKey: "reason_payment",
    phrases: [
      "pay with gift card",
      "pay using gift cards",
      "pay with an itunes gift card",
      "pay with a google play gift card",
      "purchase gift cards",
      "wire transfer immediately",
      "western union",
      "moneygram",
      "bitcoin payment",
      "pay in bitcoin",
      "cryptocurrency payment required",
      // Spanish
      "pague con tarjeta de regalo",
      "pague con tarjetas de regalo",
      "compre tarjetas de regalo",
      "transferencia bancaria inmediata",
      "pague con bitcoin"
    ]
  },

  giftCardAsk: {
    weight: 5,
    reasonKey: "reason_giftCardAsk",
    phrases: [
      "send me the numbers on the back",
      "send me the codes",
      "read me the numbers",
      "gift card codes",
      "scratch off the back",
      "scratch the back of the card",
      "take a photo of the card",
      "buy gift cards and send",
      // Spanish
      "envíeme los códigos",
      "los números de atrás de la tarjeta",
      "compre tarjetas de regalo y envíe",
      "una foto de la tarjeta",
      // German
      "kaufen sie geschenkkarten",
      "senden sie mir die codes",
      // French
      "achetez des cartes-cadeaux",
      "envoyez-moi les codes",
      // Italian
      "compra carte regalo",
      "inviami i codici",
      // Portuguese
      "compre cartões-presente",
      "envie-me os códigos"
    ]
  },

  // The same ask in tú, the form a grandchild uses - email only. On a web page
  // "envíame los códigos" is ordinary Spanish: a classmate asking for source
  // code, a teacher collecting homework, gamers swapping friend codes. Scored
  // there, all three got the "might be a scam" strip.
  giftCardAskTu: {
    weight: 5,
    reasonKey: "reason_giftCardAsk",
    emailOnly: true,
    phrases: [
      "envíame los códigos",
      "mándame los códigos"
    ]
  },

  // "Don't tell your parents / your family / your bank." The scam needs the
  // person cut off from anyone who would say "that's not him, ring him".
  // Light on its own, because families keep happy secrets too: "don't tell
  // Mom about the surprise party" and "keep this between us" are not here,
  // and a grandchild who really did dent the car may well write "don't tell
  // Mom and Dad yet". It counts when it arrives with the money ask.
  //
  // Weight 1, not 2: an AARP piece describing the grandparent scam quotes
  // "please don't tell Mom or Dad" AND "bail money", and at 2 + 2 that
  // article reached the caution strip, below the score where the
  // teaching-page cap applies. With the gift-card or wire ask the real scam
  // still clears 6.
  //
  // Email only: the grandparent scam arrives by email or phone, never as a
  // web page, and on the web these words are news, advice columns and family
  // blogs. 1.1.2 did not score them on the web and neither does this.
  secrecy: {
    weight: 1,
    reasonKey: "reason_secrecy",
    emailOnly: true,
    claimOnly: true,
    phrases: [
      "don't tell mom or dad",
      "don't tell mom and dad",
      "do not tell mom or dad",
      "do not tell mom and dad",
      "don’t tell mom or dad",
      "don’t tell mom and dad",
      "don't tell my parents",
      "do not tell my parents",
      "don’t tell my parents",
      "not to tell his parents",
      "not to tell her parents",
      "don't tell his parents",
      "don't tell her parents",
      "don't tell your family",
      "do not tell your family",
      "don’t tell your family",
      "don't tell anyone in the family",
      "don't tell your bank",
      "do not tell your bank",
      "don’t tell your bank",
      "do not tell the bank",
      "don't tell the bank",
      // Spanish
      "no le digas nada a mamá ni a papá",
      "no le digas a mamá ni a papá",
      "no les digas nada a mis papás",
      "no les digas a mis padres",
      "no le diga a su familia",
      "no le cuente a su familia",
      "no le diga nada a su familia",
      "no le diga a su banco",
      "no le diga nada a su banco"
    ]
  },

  // A relative arrested or in jail and needing money for it. Only the money
  // and the arrest: an accident, a hospital or a borrowed phone are things
  // real families email about, and a real relative in trouble is exactly who
  // should NOT be met with a warning.
  //
  // Email only. On the web, arrest and bail words come together in every
  // crime report ("a warrant has been issued ... could not pay the bail"),
  // and next to threats' "warrant has been issued" or "orden de arresto" they
  // gave ordinary local news the caution strip, in English and in Spanish.
  // For the same reason the bail ask is first person ("pay my bail"), not the
  // reporter's "pay the bail" / "pagar la fianza": a news digest in the inbox
  // is no worse than in 1.1.2 either.
  familyEmergency: {
    weight: 2,
    reasonKey: "reason_familyEmergency",
    emailOnly: true,
    claimOnly: true,
    phrases: [
      "bail money",
      "money for bail",
      "money for my bail",
      "pay my bail",
      "post my bail",
      "bail me out",
      "your grandson was arrested",
      "your granddaughter was arrested",
      "your grandson has been arrested",
      "your granddaughter has been arrested",
      "your grandson is in jail",
      "your granddaughter is in jail",
      "i got arrested",
      "i've been arrested",
      "i have been arrested",
      "i'm in jail",
      "i am in jail",
      // Spanish
      "dinero para la fianza",
      "pagar mi fianza",
      "estoy en la cárcel",
      "estoy detenido",
      "estoy detenida",
      "me arrestaron",
      "su nieto fue arrestado",
      "su nieta fue arrestada",
      "su nieto está detenido",
      "su nieta está detenida"
    ]
  },

  // A threat to cut off Medicare or Social Security. Named programmes only:
  // "your benefits will be suspended" alone is what a real unemployment
  // office writes when a form is late.
  //
  // Not in threats, for two reasons. On the web these sentences are mostly
  // true: a reentry or legal-aid page explains that "your Social Security
  // benefits will be suspended" after 30 days in jail and gives SSA's real
  // number, 1-800-772-1213, and in threats the toll-free rule added +1 and
  // put the caution strip on it. And in email, threats earns that same +1, so
  // a Part D plan's "verify your Medicare number ... your Medicare coverage
  // will be suspended. Questions? 1-866-..." reached 7. Email only, no bonus.
  benefitsThreat: {
    weight: 3,
    reasonKey: "reason_threats",
    emailOnly: true,
    claimOnly: true,
    phrases: [
      "medicare coverage will be suspended",
      "medicare benefits will be suspended",
      "medicare card will be suspended",
      "medicare card will be deactivated",
      "social security benefits will be suspended",
      // Spanish
      "cobertura de medicare será suspendida",
      "beneficios de medicare serán suspendidos",
      "beneficios del seguro social serán suspendidos"
    ]
  },

  // Asking for a Medicare or Social Security number in a message. Medicare
  // and Social Security already have the number and never ask for it this
  // way. Verbs that hand the number over ("confirm", "reply with", "send"),
  // never the bare words: a real plan letter says "have your Medicare number
  // ready", a real bank form "provide your Social Security number" to open an
  // account.
  //
  // Not "verify your Medicare number" or "your Medicare number and date of
  // birth": that pair is the identity check every plan, pharmacy and hospital
  // runs ("when you call, we will ask you to verify your Medicare number and
  // date of birth"; "enter your Medicare number and date of birth so we can
  // verify your coverage"). A Part D enrolment email that says it and warns
  // that unpaid premiums suspend coverage scored exactly 6 with it, the same
  // as the scam. The scam's own wording - "confirm", "reply with" - still
  // matches.
  benefitsAsk: {
    weight: 3,
    reasonKey: "reason_benefitsAsk",
    // Email only: a web form asking for these is how hospitals, pharmacies and
    // tax preparers verify identity. See guardianAnalyze.
    emailOnly: true,
    phrases: [
      "confirm your medicare number",
      "reply with your medicare number",
      "send your medicare number",
      "send us your medicare number",
      "update your medicare number",
      "confirm your medicare id",
      "your medicare number and social security number",
      "confirm your social security number",
      "verify your social security number",
      "reply with your social security number",
      "send us your social security number",
      // Spanish
      "confirme su número de medicare",
      "confirma su número de medicare",
      "confirme su número de seguro social",
      "verifique su número de seguro social"
    ]
  },

  cryptoSeed: {
    weight: 6,
    reasonKey: "reason_cryptoSeed",
    phrases: [
      "recovery phrase",
      "seed phrase",
      "secret recovery phrase",
      "mnemonic phrase",
      "12-word phrase",
      "24-word phrase",
      "12 word phrase",
      "24 word phrase",
      "enter your recovery phrase",
      "import your wallet",
      "validate your wallet",
      "sync your wallet",
      "restore your wallet",
      "wallet validation",
      "enter your private key",
      "your private key",
      // Spanish / other
      "frase de recuperación",
      "frase semilla",
      "clave privada"
    ]
  },

  renewalScam: {
    weight: 2,
    reasonKey: "reason_renewalScam",
    phrases: [
      "your subscription has been renewed",
      "has been auto-renewed",
      "auto renewal of your subscription",
      "your subscription will renew automatically",
      "to cancel the subscription call",
      "to cancel this charge",
      "renewal amount",
      "will be debited from your account",
      "your annual subscription",
      "invoice number",
      "geek squad protection",
      // Spanish
      "su suscripción ha sido renovada",
      "se ha renovado automáticamente",
      "para cancelar llame",
      "monto de renovación",
      "será debitado de su cuenta"
    ]
  },

  urgency: {
    weight: 1,
    reasonKey: "reason_urgency",
    phrases: [
      "immediate action required",
      "act now",
      "within 24 hours",
      "within the next 5 minutes",
      "before it's too late",
      "expires today",
      "your session will expire",
      "urgent response required",
      "time is running out",
      "offer expires in",
      "do this right away",
      // Spanish
      "acción inmediata requerida",
      "actúe ahora",
      "dentro de 24 horas",
      "antes de que sea tarde",
      "expira hoy",
      "su sesión expirará",
      "el tiempo se acaba",
      "hágalo de inmediato"
    ]
  }
};

// Login pages that scammers clone pixel-for-pixel. These phrases are the
// distinctive wording of the REAL sign-in screens (in both languages);
// when they appear next to a credential input on a domain that is not the
// real one, the page is a credential-stealing clone. Note the phrases are
// deliberately specific ("forgot email?" is Google's wording; normal sites
// say "forgot password?") so legit third-party login pages that merely
// OFFER "Continue with Google" never match.
const GUARDIAN_LOGIN_CLONES = [
  {
    display: "Google",
    homeDomain: "google.com",
    domains: ["google.com"],
    phrases: [
      "use your google account",
      "to continue to google",
      "not your computer? use guest mode",
      "forgot email?",
      // Spanish
      "usa tu cuenta de google",
      "¿olvidaste el correo electrónico?",
      "¿no es tu computadora? usa el modo de invitado"
    ]
  },
  {
    display: "Microsoft",
    homeDomain: "microsoft.com",
    domains: ["microsoft.com", "live.com", "outlook.com", "office.com"],
    phrases: [
      "use your microsoft account",
      "sign in to continue to outlook",
      "pick an account",
      "no account? create one",
      "email, phone, or skype",
      // Spanish
      "usa tu cuenta de microsoft",
      "¿no tienes una cuenta? crea una",
      "correo electrónico, teléfono o skype"
    ]
  }
];

// Brands commonly impersonated in phishing, with their real domains.
// If a page leans on one of these names but is NOT on the real domain
// and asks for credentials, that is a strong phishing signal.
const GUARDIAN_BRANDS = [
  { name: "paypal", display: "PayPal", domains: ["paypal.com"] },
  { name: "amazon", display: "Amazon", domains: ["amazon.com"] },
  { name: "apple", display: "Apple", domains: ["apple.com", "icloud.com"] },
  { name: "microsoft", display: "Microsoft", domains: ["microsoft.com", "live.com", "outlook.com", "office.com"] },
  { name: "netflix", display: "Netflix", domains: ["netflix.com"] },
  { name: "chase", display: "Chase", domains: ["chase.com"] },
  { name: "wells fargo", display: "Wells Fargo", domains: ["wellsfargo.com"] },
  { name: "bank of america", display: "Bank of America", domains: ["bankofamerica.com"] },
  { name: "citibank", display: "Citibank", domains: ["citi.com"] },
  { name: "capital one", display: "Capital One", domains: ["capitalone.com"] },
  { name: "usps", display: "USPS", domains: ["usps.com"] },
  { name: "fedex", display: "FedEx", domains: ["fedex.com"] },
  { name: "ups", display: "UPS", domains: ["ups.com"] },
  { name: "irs", display: "the IRS", domains: ["irs.gov"] },
  { name: "social security", display: "Social Security", domains: ["ssa.gov"] },
  { name: "medicare", display: "Medicare", domains: ["medicare.gov"] },
  { name: "ebay", display: "eBay", domains: ["ebay.com"] },
  { name: "facebook", display: "Facebook", domains: ["facebook.com"] },
  { name: "walmart", display: "Walmart", domains: ["walmart.com"] },
  { name: "costco", display: "Costco", domains: ["costco.com"] },
  { name: "norton", display: "Norton", domains: ["norton.com"] },
  { name: "mcafee", display: "McAfee", domains: ["mcafee.com"] },
  { name: "geek squad", display: "Geek Squad", domains: ["bestbuy.com"] },
  // Commonly impersonated in the wild (seen in live phishing feeds)
  { name: "roblox", display: "Roblox", domains: ["roblox.com"] },
  { name: "spotify", display: "Spotify", domains: ["spotify.com"] },
  { name: "steam", display: "Steam", domains: ["steampowered.com", "steamcommunity.com"] },
  { name: "discord", display: "Discord", domains: ["discord.com", "discord.gg"] },
  { name: "coinbase", display: "Coinbase", domains: ["coinbase.com"] },
  { name: "binance", display: "Binance", domains: ["binance.com"] },
  { name: "kraken", display: "Kraken", domains: ["kraken.com"] },
  { name: "metamask", display: "MetaMask", domains: ["metamask.io"] },
  { name: "ledger", display: "Ledger", domains: ["ledger.com"] },
  { name: "imtoken", display: "imToken", domains: ["token.im", "imtoken.com"] },
  { name: "trust wallet", display: "Trust Wallet", domains: ["trustwallet.com"] },
  { name: "trezor", display: "Trezor", domains: ["trezor.io"] },
  { name: "exodus", display: "Exodus", domains: ["exodus.com"] },
  { name: "phantom", display: "Phantom", domains: ["phantom.app"] },
  { name: "roku", display: "Roku", domains: ["roku.com"] },
  { name: "disney", display: "Disney", domains: ["disney.com", "disneyplus.com"] },
  { name: "dpd", display: "DPD", domains: ["dpd.com", "dpd.co.uk"] },
  { name: "correos", display: "Correos", domains: ["correos.es"] },
  { name: "bancolombia", display: "Bancolombia", domains: ["bancolombia.com"] },
  { name: "linkedin", display: "LinkedIn", domains: ["linkedin.com"] },
  { name: "instagram", display: "Instagram", domains: ["instagram.com"] },
  { name: "whatsapp", display: "WhatsApp", domains: ["whatsapp.com"] },
  { name: "docusign", display: "DocuSign", domains: ["docusign.com", "docusign.net"] },
  { name: "robinhood", display: "Robinhood", domains: ["robinhood.com"] },
  { name: "att", display: "AT&T", domains: ["att.com"] },
  { name: "twitter", display: "Twitter", domains: ["twitter.com", "x.com"] }
];

// Remote-control tools. All legitimate software, but tech-support
// scammers walk victims through installing them while on the phone, then
// take over the computer and the bank account. Guardian shows a calm
// stop-and-think caution on these sites instead of a scam warning.
const GUARDIAN_REMOTE_TOOLS = [
  "anydesk.com",
  "teamviewer.com",
  "ultraviewer.net",
  "rustdesk.com",
  "splashtop.com",
  "logmein.com",
  "getscreen.me",
  "remotedesktop.google.com"
];

// Wording that means the page is TEACHING about a scam rather than running
// one: a sheriff's fraud-alert page, a senior centre newsletter, a library
// class, a relative's blog post about what happened to their mother. Such a
// page quotes the scam's own words - "your computer is infected", a toll-free
// number - and so scores exactly like the thing it is warning about. The
// audience for those pages is the audience for Guardian, and covering a
// library's scam-awareness article with "STOP. This is a scam." is both wrong
// and the most embarrassing way to be wrong.
//
// These are phrases a scam cannot use without defeating itself: a page telling
// you to hang up, not to call, and that Microsoft will never phone you is not
// trying to get you to call. Measured against the scam texts in
// practice/scenarios.js, none reaches two of these; the awareness pages above
// carry three or more. Two are required, and see guardianAnalyze for the
// narrow circumstances in which they are allowed to count.
const GUARDIAN_TEACHING_MARKERS = [
  "hang up",
  "do not call",
  "don't call",
  "never call",
  "will never call",
  "never ask for",
  "will never ask",
  "do not give out",
  "never give out",
  "do not share your",
  "how to spot",
  "how to avoid",
  "how to protect",
  "protect yourself",
  "this is a scam",
  "these scams",
  "a common scam",
  "scam warning",
  "fraud alert",
  "report it to",
  "report this to",
  "if someone calls",
  "if you get a call",
  "scammers",
  "con artists",
  "was targeted",
  "were targeted",
  "do not respond",
  "delete the email",
  "block the number",
  // Spanish
  "cuelgue",
  "no llame",
  "nunca le pedirá",
  "nunca le pediremos",
  "cómo detectar",
  "protéjase",
  "es una estafa",
  "los estafadores",
  "denúncielo"
];
