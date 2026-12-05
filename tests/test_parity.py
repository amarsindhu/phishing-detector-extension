"""Checks that the Chrome extension's JavaScript gives the SAME features and
predictions as the Python code it was trained with.

Needs Node.js installed (https://nodejs.org). Run from the project folder:
    python tests/test_parity.py
"""
import json
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from features import extract_features  # noqa: E402

MODEL = ROOT / "extension" / "model.json"

HANDMADE = [
    "https://www.google.com/search?q=hello+world&hl=en#top", "HTTP://EXAMPLE.COM:8080/Path;params?x=1",
    "example.com", "  http://spaced.com/x  ", "http://user:pass@evil.com/login", "http://192.168.1.1:8080/admin",
    "http://[::1]/", "http://[2001:db8::1]:8080/x", "http://[abc/x", "http://abc]/x", "http://[1.2.3.4]/x",
    "http://[v1.fe80::a+en1]/", "http://a.b.c.d.e.f.com/", "http://sub.example.com./", "http://-dash--host-.com/",
    "http://xn--80ak6aa92e.com/", "https://m\u00fcnchen.de/stra\u00dfe", "http://a.com//double//slash",
    "http://a.com/a;b;c/d;e?f;g", "ftp://files.host.com/pub;type=a", "chrome://settings", "javascript:alert(1)",
    "http://a.com:abc/", "http://a.com:/", "http://a.com:99999/", "http://telen0r.xyz/login?verify=1",
    "bit.ly/abc", "https://t.co/xyz", "http://paypa1-secure.top/otp", "", "   ", "://", "http://", "http:///path",
    "http://?q=1", "http://#frag", "https://www.facebook.com/", "https://telenor.com.pk/login", "http://0.0.0.0/",
    "http://256.1.1.1/", "http://01.2.3.4/", "http://1.2.3/", "http://[::ffff:1.2.3.4]/", "http://[1::]/",
    "http://[fe80::1%eth0]/", "http://\uff03evil.com/", "http://a\u2100b.com/", "http://EXAMPLE.com/UPPER/Case?Q=A",
    "www.easypaisa-reward-claim.top/bonus", "http://jazz.verify-account.win/login.php?otp=1&alert=2",
    "https://accounts.google.com/signin/v2/identifier?service=mail&continue=https%3A%2F%2Fmail.google.com",
    "http://x.com/" + "a/" * 80, "HtTpS://MiXeD.CaSe.CoM", "http://a.com/\t\nx", "http://trailing.dot./",
]

TOKENS = {
    "scheme": ["http://", "https://", "HTTP://", "ftp://", "", "x-y.z://", "sip://"],
    "user": ["", "", "", "u@", "u:p@", "@@", "a@b@"],
    "host": ["example.com", "a-b--c.net", "www.test.pk", "1.2.3.4", "[::1]", "[bad", "bad]", "[1:2:3:4:5:6:7:8]",
             "x.y.z.w.example.org", "xn--e1afmkfd.xn--p1ai", "caf\u00e9.fr", "telen0r-login.xyz", "paypa1.com",
             "\uff21.com", "127.0.0.1", "...", ".lead.com", "trail.com.", "UP.Case.COM", "a_b.com", "bit.ly"],
    "port": ["", "", "", ":80", ":x", ":", ":65536", ":8080"],
    "path": ["", "/", "/a/b/c", "//", "/a;b", "/login?x=1&y=2", "?q=1#f", ";p", "/%E2%82%AC", "/\u20ac", "#h",
             "/verify/account.php?id=5&otp=3", "/a;b/c;d?e", "?a=b&&c", "/x y", "/\t/"],
}


def fuzz(n: int, seed: int = 11):
    rnd = random.Random(seed)
    for _ in range(n):
        yield "".join(rnd.choice(TOKENS[k]) for k in ("scheme", "user", "host", "port", "path"))


def close(a, b):
    return abs(a - b) < 1e-9


def main() -> int:
    if not MODEL.exists():
        sys.exit("extension/model.json not found - run train.py first")
    node = shutil.which("node")
    if not node:
        sys.exit("Node.js is not installed - get it from https://nodejs.org (it is only needed for this test)")

    model = json.loads(MODEL.read_text(encoding="utf-8"))
    urls = HANDMADE + list(fuzz(3000)) + [s["url"] for s in model["selftest"]]

    with tempfile.TemporaryDirectory() as tmp:
        urls_file = Path(tmp) / "urls.json"
        urls_file.write_text(json.dumps(urls), encoding="utf-8")
        res = subprocess.run([node, str(ROOT / "tests" / "run_js.js"), str(urls_file), str(MODEL)],
                             capture_output=True, text=True, encoding="utf-8")
    if res.returncode != 0:
        print(res.stderr)
        return 1
    js_out = json.loads(res.stdout)

    # The same model, evaluated by scikit-learn-free Python? Use saved model.joblib if present.
    py_model = None
    joblib_path = ROOT / "model.joblib"
    if joblib_path.exists():
        import joblib
        py_model = joblib.load(joblib_path)

    feature_bad, proba_bad = [], []
    for url, js in zip(urls, js_out):
        py = extract_features(url)
        diffs = {k: (py[k], js["features"].get(k)) for k in py if not close(py[k], js["features"].get(k, float("nan")))}
        if diffs:
            feature_bad.append((url, diffs))
        if py_model is not None:
            row = pd.DataFrame([py])[py_model["columns"]]
            p_py = float(py_model["model"].predict_proba(row)[0][1])
            if abs(p_py - js["p"]) > 2e-3:
                proba_bad.append((url, p_py, js["p"]))

    print(f"Checked {len(urls)} URLs")
    print(f"  features that differ : {len(feature_bad)}")
    if py_model is not None:
        print(f"  predictions that differ: {len(proba_bad)}")
    for url, diffs in feature_bad[:10]:
        print("   FEATURE MISMATCH", repr(url), diffs)
    for url, a, b in proba_bad[:10]:
        print("   PREDICTION MISMATCH", repr(url), f"python={a:.4f} js={b:.4f}")
    ok = not feature_bad and not proba_bad
    print("PASS: the extension matches Python." if ok else "FAIL: see mismatches above.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
