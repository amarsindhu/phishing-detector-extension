"""Export a trained scikit-learn RandomForest to JSON, so the Chrome extension
can run it by itself: no Python, no server, no internet."""
import json
from pathlib import Path

import pandas as pd

from detector import KNOWN_BRANDS, LEET_MAP, RISKY_TLDS, SHORTENER_DOMAINS, SUSPICIOUS_KEYWORDS
from features import extract_features


def _tree_to_dict(estimator) -> dict:
    t = estimator.tree_
    leaf = t.children_left == -1
    counts = t.value[:, 0, :]
    prob_phish = counts[:, 1] / counts.sum(axis=1)
    return {
        "l": t.children_left.tolist(),
        "r": t.children_right.tolist(),
        "f": [0 if is_leaf else int(f) for f, is_leaf in zip(t.feature, leaf)],
        # 9 significant digits is plenty: inputs are compared as float32 anyway
        "t": [0 if is_leaf else float(f"{x:.9g}") for x, is_leaf in zip(t.threshold, leaf)],
        "v": [round(float(p), 4) if is_leaf else 0 for p, is_leaf in zip(prob_phish, leaf)],
    }


def export_forest(model, columns, path, thresholds, selftest_urls=()):
    assert list(model.classes_) == [0, 1], "expected labels 0 (legit) and 1 (phishing)"
    selftest = []
    for url in selftest_urls:
        row = pd.DataFrame([extract_features(url)])[columns]
        selftest.append({"url": url, "p": round(float(model.predict_proba(row)[0][1]), 4)})

    data = {
        "version": 1,
        "columns": list(columns),
        "thresholds": thresholds,
        "config": {  # same lists detector.py uses, so JS and Python can never drift apart
            "risky_tlds": sorted(RISKY_TLDS),
            "shorteners": sorted(SHORTENER_DOMAINS),
            "keywords": sorted(SUSPICIOUS_KEYWORDS),
            "brands": KNOWN_BRANDS,
            "leet": {chr(k): v for k, v in LEET_MAP.items()},
        },
        "trees": [_tree_to_dict(e) for e in model.estimators_],
        "selftest": selftest,
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    return path.stat().st_size
