"""Train and compare phishing-URL classifiers, then export a compact model
for the Chrome extension (extension/model.json).

Usage:
    python train.py data/malicious_phish.csv

The CSV needs two columns: url, label
(label can be 1/0, or words like phishing/bad vs legitimate/good/benign).
"""
import sys
import warnings

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from detector import analyze_url
from export_model import export_forest
from features import extract_features

# Harmless scikit-learn/joblib version notice that clutters the output
warnings.filterwarnings("ignore", category=UserWarning, module="sklearn.utils.parallel")

MAX_ROWS = 50000
PHISH_WORDS = {"1", "phishing", "bad", "malicious", "defacement", "malware"}

# The small forest that ships inside the extension. Smaller = faster download,
# but slightly less accurate. If model.json is too big, lower these numbers.
COMPACT = dict(n_estimators=50, max_depth=12, min_samples_leaf=10, random_state=42, n_jobs=-1)
THRESHOLDS = {"likely": 0.85, "suspicious": 0.60}  # "Likely phishing" / "Suspicious" cutoffs
EXTENSION_MODEL_PATH = "extension/model.json"


def load(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    df.columns = [c.strip().lower() for c in df.columns]
    if "type" in df.columns and "label" not in df.columns:
        df = df.rename(columns={"type": "label"})  # Kaggle "malicious_phish.csv"
        # keep only benign vs phishing (drop malware/defacement)
        df = df[df["label"].astype(str).str.lower().isin(["benign", "phishing"])]
    df = df[["url", "label"]].dropna().drop_duplicates(subset="url")
    df["label"] = df["label"].astype(str).str.strip().str.lower().isin(PHISH_WORDS).astype(int)
    return df


def rule_score(url: str) -> int:
    """Score from the original hand-written rules (never crashes on broken URLs)."""
    for candidate in (url, url.replace("[", "").replace("]", ""), ""):
        try:
            return analyze_url(candidate).score
        except ValueError:
            continue
    return 0


def report(name, y_true, y_pred):
    print(f"\n=== {name} ===")
    print(classification_report(y_true, y_pred, target_names=["legit", "phishing"], digits=3))
    print("Confusion matrix [[TN FP] [FN TP]]:\n", confusion_matrix(y_true, y_pred))


def main(path: str) -> None:
    df = load(path)
    if len(df) > MAX_ROWS:  # keep training fast on huge datasets
        df = df.sample(MAX_ROWS, random_state=42)
    print(f"Loaded {len(df)} URLs | phishing: {df.label.sum()} | legit: {(df.label == 0).sum()}")

    X = pd.DataFrame([extract_features(u) for u in df["url"]], index=df.index)
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    urls_test = df.loc[X_test.index, "url"]

    # Baseline: your original rules (score >= 25 means Suspicious or worse)
    rule_pred = urls_test.map(rule_score).ge(25).astype(int)
    report("BASELINE: rules only", y_test, rule_pred)

    lr = make_pipeline(StandardScaler(), LogisticRegression(max_iter=1000)).fit(X_train, y_train)
    report("Logistic Regression", y_test, lr.predict(X_test))

    big = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1).fit(X_train, y_train)
    report("Random Forest (full size, for comparison)", y_test, big.predict(X_test))

    compact = RandomForestClassifier(**COMPACT).fit(X_train, y_train)
    proba = compact.predict_proba(X_test)[:, 1]
    report("Compact Random Forest at a 50% cutoff (ships in the extension)", y_test, (proba >= 0.5).astype(int))

    print("\nCompact forest at different cutoffs (the extension's own alert levels are marked):")
    for t in sorted({0.25, 0.35, 0.50, THRESHOLDS["suspicious"], THRESHOLDS["likely"]}):
        pred = (proba >= t).astype(int)
        mark = "  <- 'Suspicious' alert" if t == THRESHOLDS["suspicious"] else "  <- 'Likely phishing' alert" if t == THRESHOLDS["likely"] else ""
        print(f"  cutoff {t:.2f}: recall {recall_score(y_test, pred):.3f} | "
              f"precision {precision_score(y_test, pred):.3f} | false alarms {int(((pred == 1) & (y_test == 0)).sum())}{mark}")

    imp = pd.Series(compact.feature_importances_, index=X.columns).sort_values(ascending=False)
    print("\nTop features:\n", imp.head(10).round(3))

    # Export for the Chrome extension (+ 100 test URLs the extension uses to check itself)
    selftest_urls = urls_test.sample(min(100, len(urls_test)), random_state=1).tolist()
    size = export_forest(compact, list(X.columns), EXTENSION_MODEL_PATH, THRESHOLDS, selftest_urls)
    joblib.dump({"model": compact, "columns": list(X.columns)}, "model.joblib")
    print(f"\nSaved {EXTENSION_MODEL_PATH} ({size / 1024 / 1024:.2f} MB) - this is what the Chrome extension uses.")
    if size > 4 * 1024 * 1024:
        print("It is quite large: lower n_estimators or max_depth in COMPACT and run again.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python train.py path/to/urls.csv")
    main(sys.argv[1])
