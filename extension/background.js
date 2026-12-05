importScripts("features.js"); // the ML model code (see features.js)

const RISKY_TLDS = [
  ".xyz", ".top", ".club", ".online", ".site", ".win", ".vip",
  ".icu", ".buzz", ".gq", ".tk", ".ml", ".cf", ".ga", ".click", ".link"
];

const SHORTENER_DOMAINS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
  "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy"
]);

const SUSPICIOUS_KEYWORDS = [
  "login", "signin", "verify", "verification", "update", "secure",
  "account", "banking", "confirm", "claim", "bonus", "prize",
  "reward", "otp", "wallet", "support", "alert", "suspended"
];

const KNOWN_BRANDS = {
  telenor: ["telenor.com.pk", "telenor.com"],
  jazz: ["jazz.com.pk", "jazzcash.com.pk"],
  easypaisa: ["easypaisa.com.pk"],
  hbl: ["hbl.com", "hblpak.com"],
  meezan: ["meezanbank.com"],
  ubl: ["ubldigital.com"],
  nayapay: ["nayapay.com"],
  sadapay: ["sadapay.pk"],
  google: ["google.com", "google.com.pk"],
  facebook: ["facebook.com", "fb.com"],
  instagram: ["instagram.com"],
  whatsapp: ["whatsapp.com"],
  microsoft: ["microsoft.com", "live.com", "office.com"],
  apple: ["apple.com", "icloud.com"],
  paypal: ["paypal.com"],
  netflix: ["netflix.com"],
  amazon: ["amazon.com"]
};

function deLeet(str) {
  const map = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
  return str.replace(/[013457@$]/g, (ch) => map[ch] || ch);
}

function isIpAddress(hostname) {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(":");
}

function matchesOfficialDomain(hostname, officialList) {
  return officialList.some((official) => hostname === official || hostname.endsWith("." + official));
}

function analyzeUrlLocal(rawUrl, hasPasswordField = false) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_e) {
    return { domain: "Invalid link", score: 0, verdict: "Suspicious", reasons: ["Could not read a valid website address"] };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const fullPath = `${parsed.pathname}?${parsed.search}`.toLowerCase();
  let score = 0;
  const reasons = [];

  if (isIpAddress(hostname)) {
    score += 45;
    reasons.push("Uses a raw IP address instead of a real website name");
  }

  if (SHORTENER_DOMAINS.has(hostname)) {
    score += 35;
    reasons.push("Shortened link hides the real destination website");
  }

  const normalizedHost = deLeet(hostname);
  let impersonatedBrand = null;
  for (const [brand, officialList] of Object.entries(KNOWN_BRANDS)) {
    if (matchesOfficialDomain(hostname, officialList)) {
      impersonatedBrand = null;
      break;
    }
    if (hostname.includes(brand) || normalizedHost.includes(brand)) {
      impersonatedBrand = brand;
      break;
    }
  }

  if (impersonatedBrand) {
    score += 50;
    reasons.push(`Imitates ${impersonatedBrand} but is not official`);
  }

  const matchedTld = RISKY_TLDS.find((tld) => hostname.endsWith(tld));
  if (matchedTld) {
    score += 25;
    reasons.push(`Risky domain ending (${matchedTld})`);
  }

  if (hasPasswordField) {
    const isKnownSafe = Object.values(KNOWN_BRANDS).some((list) => matchesOfficialDomain(hostname, list));
    if (!isKnownSafe) {
      score += 25;
      reasons.push("Asks for a password on this page");
    }
  }

  if (parsed.username || parsed.password) {
    score += 40;
    reasons.push("Contains an '@' symbol used to disguise the real address");
  }

  if (!isIpAddress(hostname) && hostname.split(".").length - 1 >= 3) {
    score += 15;
    reasons.push("Unusually long chain of subdomains");
  }

  if ((hostname.match(/-/g) || []).length >= 2) {
    score += 15;
    reasons.push("Uses multiple hyphens often seen in lookalike links");
  }

  const matchedKw = SUSPICIOUS_KEYWORDS.filter((kw) => hostname.includes(kw) || fullPath.includes(kw));
  if (matchedKw.length > 0) {
    score += Math.min(20, matchedKw.length * 10);
    reasons.push(`Contains urgent or login wording (${matchedKw.slice(0, 2).join(", ")})`);
  }

  if (parsed.protocol === "http:" && (matchedKw.length > 0 || hasPasswordField || impersonatedBrand)) {
    score += 15;
    reasons.push("Uses insecure HTTP instead of encrypted HTTPS");
  }

  score = Math.min(100, score);
  let verdict = "Looks OK";
  if (score >= 60) verdict = "Likely phishing";
  else if (score >= 25) verdict = "Suspicious";
  else if (reasons.length === 0) reasons.push("No common phishing signs found in this link");

  return { url: rawUrl, domain: hostname, score, verdict, reasons: reasons.slice(0, 3) };
}

// ---------- ML model (runs inside the browser, no server needed) ----------
let modelPromise = null;

function loadModel() {
  if (!modelPromise) {
    modelPromise = fetch(chrome.runtime.getURL("model.json"))
      .then((res) => {
        if (!res.ok) throw new Error("model.json not found");
        return res.json();
      })
      .then((model) => {
        selfTest(model);
        return model;
      })
      .catch((err) => {
        console.warn("[Phishing Detector] Could not load model.json:", err);
        modelPromise = null; // try again next time
        return null;
      });
  }
  return modelPromise;
}

// Checks the JavaScript model against answers Python recorded during training.
function selfTest(model) {
  const tests = model.selftest || [];
  const bad = tests.filter((t) => Math.abs(self.PhishFeatures.predictUrl(model, t.url) - t.p) > 0.002);
  if (bad.length === 0) console.log(`[Phishing Detector] Self-test passed: ${tests.length}/${tests.length} predictions match Python.`);
  else console.warn(`[Phishing Detector] Self-test FAILED: ${bad.length}/${tests.length} predictions differ from Python.`, bad.slice(0, 3));
}

function isOfficialBrandSite(hostname) {
  return Object.values(KNOWN_BRANDS).some((list) => matchesOfficialDomain(hostname, list));
}

const SEVERITY = { "Looks OK": 0, "Suspicious": 1, "Likely phishing": 2 };

async function analyzeUrl(url, hasPasswordField = false) {
  const rules = analyzeUrlLocal(url, hasPasswordField);
  const model = await loadModel();
  if (!model || rules.domain === "Invalid link") return { ...rules, source: "rules-only" };

  // Official sites of known brands are trusted (the model can misjudge long, legit URLs)
  if (isOfficialBrandSite(rules.domain)) {
    return { url, domain: rules.domain, score: 0, verdict: "Looks OK", reasons: ["Official website of a known brand"], source: "ml-local" };
  }

  const prob = self.PhishFeatures.predictUrl(model, url);
  let verdict = "Looks OK";
  if (prob >= model.thresholds.likely) verdict = "Likely phishing";
  else if (prob >= model.thresholds.suspicious) verdict = "Suspicious";

  // Safety net: strong rule hits (e.g. a fake brand site) can raise the verdict, never lower it
  if (SEVERITY[rules.verdict] === 2 && SEVERITY[verdict] < 2) verdict = "Likely phishing";

  const reasons = [`ML model: ${Math.round(prob * 100)}% chance this is phishing`]
    .concat(rules.reasons.filter((r) => !r.startsWith("No common phishing")))
    .slice(0, 3);
  return { url, domain: rules.domain, score: Math.round(prob * 100), verdict, reasons, ml_probability: prob, source: "ml-local" };
}

function updateBadge(tabId, verdict) {
  let text = "OK", color = "#1B5E20";
  if (verdict === "Likely phishing") { text = "!"; color = "#B71C1C"; }
  else if (verdict === "Suspicious") { text = "?"; color = "#E65100"; }
  // The tab may have been closed while we were checking it; ignore that quietly.
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
}

async function evaluateTab(tabId, url) {
  if (!url || !url.startsWith("http")) return;
  let hasPasswordField = false;
  try {
    const pageInfo = await chrome.tabs.sendMessage(tabId, { type: "GET_PAGE_SIGNALS" });
    if (pageInfo) hasPasswordField = Boolean(pageInfo.hasPasswordField);
  } catch (_err) {}

  const result = await analyzeUrl(url, hasPasswordField);
  updateBadge(tabId, result.verdict);

  if (result.verdict === "Likely phishing") {
    chrome.tabs.sendMessage(tabId, { type: "SHOW_WARNING_BANNER", reasons: result.reasons }).catch(() => {});
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "ANALYZE_URL") {
    analyzeUrl(msg.url, msg.hasPasswordField).then(sendResponse);
    return true; // keep the message channel open for the async reply
  }
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) evaluateTab(tabId, tab.url);
});