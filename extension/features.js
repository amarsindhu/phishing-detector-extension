/*
 * Phishing Detector - feature extraction + Random Forest, running inside the browser.
 *
 * This file is a line-by-line port of features.py. It copies Python's urlparse
 * behaviour on purpose, so the model sees the SAME numbers here that it saw in training.
 * If you change features.py, change this file too (tests/test_parity.py checks they agree).
 */
(function (root) {
  "use strict";

  class ParseError extends Error {} // plays the role of Python's ValueError

  const USES_PARAMS = ["", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp",
    "rtsp", "rtsps", "rtspu", "sip", "sips", "mms", "sftp", "tel"];
  const SCHEME_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;

  const cpLen = (s) => Array.from(s).length; // length in characters, like Python's len()
  const countChar = (s, ch) => s.split(ch).length - 1;
  const countDigits = (s) => Array.from(s).filter((c) => /[\p{Nd}\u00B2\u00B3\u00B9]/u.test(c)).length;

  // ---------- IP address checks (mirror Python's ipaddress module) ----------
  function isIPv4(s) {
    const p = s.split(".");
    if (p.length !== 4) return false;
    return p.every((o) => /^[0-9]{1,3}$/.test(o) && !(o.length > 1 && o[0] === "0") && Number(o) <= 255);
  }

  function isIPv6(str) {
    let s = str;
    if (s.includes("/")) return false;
    const pct = s.indexOf("%");
    if (pct >= 0) {
      const zone = s.slice(pct + 1);
      if (!zone || zone.includes("%")) return false;
      s = s.slice(0, pct);
    }
    if (!s.includes(":")) return false;
    const halves = s.split("::");
    if (halves.length > 2) return false;
    const parse = (part) => (part === "" ? [] : part.split(":"));
    const head = parse(halves[0]);
    const tail = halves.length === 2 ? parse(halves[1]) : [];
    const all = head.concat(tail);
    const ipv4AllowedAtEnd = halves.length === 1 || tail.length > 0;
    let groups = 0;
    for (let i = 0; i < all.length; i++) {
      const g = all[i];
      if (i === all.length - 1 && ipv4AllowedAtEnd && g.includes(".")) {
        if (!isIPv4(g)) return false;
        groups += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) {
        groups += 1;
      } else {
        return false;
      }
    }
    return halves.length === 2 ? groups <= 7 : groups === 8;
  }

  const isIP = (s) => isIPv4(s) || isIPv6(s);

  // ---------- Python-style urlparse ----------
  function hostInfo(netloc) {
    const at = netloc.lastIndexOf("@");
    const hostinfo = at >= 0 ? netloc.slice(at + 1) : netloc;
    const open = hostinfo.indexOf("[");
    let hostname, port;
    if (open >= 0) {
      const bracketed = hostinfo.slice(open + 1);
      const close = bracketed.indexOf("]");
      hostname = close >= 0 ? bracketed.slice(0, close) : bracketed;
      const rest = close >= 0 ? bracketed.slice(close + 1) : "";
      const colon = rest.indexOf(":");
      port = colon >= 0 ? rest.slice(colon + 1) : "";
    } else {
      const colon = hostinfo.indexOf(":");
      hostname = colon >= 0 ? hostinfo.slice(0, colon) : hostinfo;
      port = colon >= 0 ? hostinfo.slice(colon + 1) : "";
    }
    return { hostname, port };
  }

  function checkBracketedHost(h) {
    if (h.startsWith("v")) {
      if (!/^v[a-fA-F0-9]+\..+$/.test(h)) throw new ParseError("IPvFuture address is invalid");
    } else if (!isIPv6(h)) {
      throw new ParseError("Invalid bracketed host");
    }
  }

  function checkBracketedNetloc(netloc) {
    const at = netloc.lastIndexOf("@");
    const hostAndPort = at >= 0 ? netloc.slice(at + 1) : netloc;
    const open = hostAndPort.indexOf("[");
    let hostname;
    if (open >= 0) {
      if (open > 0) throw new ParseError("Invalid IPv6 URL");
      const bracketed = hostAndPort.slice(open + 1);
      const close = bracketed.indexOf("]");
      hostname = close >= 0 ? bracketed.slice(0, close) : bracketed;
      const port = close >= 0 ? bracketed.slice(close + 1) : "";
      if (port && !port.startsWith(":")) throw new ParseError("Invalid IPv6 URL");
    } else {
      const colon = hostAndPort.indexOf(":");
      hostname = colon >= 0 ? hostAndPort.slice(0, colon) : hostAndPort;
    }
    checkBracketedHost(hostname);
  }

  function checkNetloc(netloc) {
    if (!netloc || /^[\x00-\x7f]*$/.test(netloc)) return;
    const n = netloc.replace(/[@:#?]/g, "");
    const n2 = n.normalize("NFKC");
    if (n === n2) return;
    for (const c of "/?#@:") {
      if (n2.includes(c)) throw new ParseError("netloc contains invalid characters under NFKC normalization");
    }
  }

  function pyUrlparse(input) {
    let url = input.replace(/^[\x00-\x20]+/, "").replace(/[\t\r\n]/g, "");
    let netloc = "", query = "", scheme = "";
    const i = url.indexOf(":");
    if (i > 0 && /^[A-Za-z]/.test(url[0]) && /^[A-Za-z0-9+.\-]+$/.test(url.slice(0, i))) {
      scheme = url.slice(0, i).toLowerCase();
      url = url.slice(i + 1);
    }
    if (url.startsWith("//")) {
      let delim = url.length;
      for (const c of "/?#") {
        const w = url.indexOf(c, 2);
        if (w >= 0) delim = Math.min(delim, w);
      }
      netloc = url.slice(2, delim);
      url = url.slice(delim);
      const hasOpen = netloc.includes("["), hasClose = netloc.includes("]");
      if ((hasOpen && !hasClose) || (hasClose && !hasOpen)) throw new ParseError("Invalid IPv6 URL");
      if (hasOpen && hasClose) checkBracketedNetloc(netloc);
    }
    const hash = url.indexOf("#");
    if (hash >= 0) url = url.slice(0, hash);
    const q = url.indexOf("?");
    if (q >= 0) { query = url.slice(q + 1); url = url.slice(0, q); }
    checkNetloc(netloc);
    let path = url;
    if (USES_PARAMS.includes(scheme) && path.includes(";")) {
      let idx;
      if (path.includes("/")) {
        idx = path.indexOf(";", path.lastIndexOf("/"));
        if (idx >= 0) path = path.slice(0, idx);
      } else {
        idx = path.indexOf(";");
        path = path.slice(0, idx);
      }
    }
    return { scheme, netloc, path, query };
  }

  function normalizeUrl(raw) {
    const cleaned = raw.trim();
    if (!cleaned) return "";
    return SCHEME_RE.test(cleaned) ? cleaned : "http://" + cleaned;
  }

  function entropy(text) {
    const chars = Array.from(text);
    if (!chars.length) return 0;
    const counts = new Map();
    for (const c of chars) counts.set(c, (counts.get(c) || 0) + 1);
    let h = 0;
    for (const n of counts.values()) {
      const p = n / chars.length;
      h -= p * Math.log2(p);
    }
    return h;
  }

  const matchesOfficial = (host, list) => list.some((o) => host === o || host.endsWith("." + o));

  // ---------- the features (same names and meaning as features.py) ----------
  function compute(rawUrl, cfg) {
    const url = normalizeUrl(rawUrl);
    const parsed = pyUrlparse(url);
    const { hostname, port } = hostInfo(parsed.netloc);
    const host = (hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "");
    const pathQuery = (parsed.path + "?" + parsed.query).toLowerCase();
    const deLeeted = Array.from(host).map((c) => (c in cfg.leet ? cfg.leet[c] : c)).join("");
    const schemeless = url.replace(SCHEME_RE, "");

    const brandFake = Object.entries(cfg.brands).some(
      ([brand, official]) => (host.includes(brand) || deLeeted.includes(brand)) && !matchesOfficial(host, official)
    );
    const digits = countDigits(host);

    return {
      url_length: cpLen(schemeless),
      host_length: cpLen(host),
      path_length: cpLen(parsed.path),
      num_dots: countChar(host, "."),
      num_hyphens: countChar(host, "-"),
      num_digits_host: digits,
      digit_ratio_host: digits / Math.max(1, cpLen(host)),
      num_subdomains: Math.max(0, countChar(host, ".") - 1),
      num_params: countChar(parsed.query, "&") + (parsed.query ? 1 : 0),
      num_slashes: countChar(parsed.path, "/"),
      host_entropy: entropy(host),
      is_ip: isIP(host) ? 1 : 0,
      has_at: parsed.netloc.includes("@") ? 1 : 0,
      has_port: port ? 1 : 0,
      is_shortener: cfg.shorteners.includes(host) ? 1 : 0,
      risky_tld: cfg.risky_tlds.some((t) => host.endsWith(t)) ? 1 : 0,
      num_keywords: cfg.keywords.filter((kw) => host.includes(kw) || pathQuery.includes(kw)).length,
      brand_impersonation: brandFake ? 1 : 0,
      double_slash_in_path: parsed.path.includes("//") ? 1 : 0,
    };
  }

  /** Never throws on broken URLs, exactly like Python's extract_features. */
  function extractFeatures(rawUrl, cfg) {
    const raw = String(rawUrl);
    const candidates = [raw, raw.split("[").join("").split("]").join("")];
    for (let i = 0; i < candidates.length; i++) {
      try {
        const f = compute(candidates[i], cfg);
        f.is_malformed = i > 0 ? 1 : 0;
        return f;
      } catch (err) {
        if (!(err instanceof ParseError)) throw err;
      }
    }
    const f = compute("http://invalid.invalid", cfg);
    f.is_malformed = 1;
    return f;
  }

  // ---------- Random Forest prediction ----------
  /** Probability (0..1) that the URL is phishing. */
  function predictUrl(model, rawUrl) {
    const feats = extractFeatures(rawUrl, model.config);
    // scikit-learn compares float32 values, so do the same here
    const x = Float32Array.from(model.columns, (c) => feats[c]);
    let sum = 0;
    for (const t of model.trees) {
      let n = 0;
      while (t.l[n] !== -1) n = x[t.f[n]] <= t.t[n] ? t.l[n] : t.r[n];
      sum += t.v[n];
    }
    return sum / model.trees.length;
  }

  const api = { extractFeatures, predictUrl };
  root.PhishFeatures = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof self !== "undefined" ? self : globalThis);
