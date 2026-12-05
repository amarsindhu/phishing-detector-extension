# Phishing Detector

A Chrome extension that flags suspicious websites using a **machine learning model that runs entirely inside your browser**. No server, no account, and no data ever leaves your computer.

<!-- After you upload a screenshot to a "screenshots" folder, delete this line's comment markers to show it:
![Phishing Detector popup](screenshots/popup.png)
-->

## Install (no Python needed)

1. Click the green **Code** button on this page → **Download ZIP**, then unzip it.
2. Open Chrome and go to `chrome://extensions`.
3. Turn on **Developer mode** (top-right).
4. Click **Load unpacked** and select the **`extension`** folder from the unzipped project.
5. Browse normally. Click the extension icon on any page to see its verdict, and a red warning banner appears on pages that look like phishing.

## What it does

For every page you open, the extension looks at the URL and returns one of three verdicts:

| Verdict | Meaning |
|---|---|
| Looks OK | Nothing suspicious found |
| Suspicious | Some warning signs (orange `?` badge) |
| Likely phishing | Strong warning signs (red `!` badge and a warning banner) |

The popup also shows the reasons, for example *"Imitates telenor but is not official"* or *"Uses a raw IP address instead of a real website name"*.

## How it works

1. **Features.** Each URL is turned into 19 numbers: length, number of dots and hyphens, how random-looking the domain is, whether it is an IP address, risky endings like `.xyz`, urgent words like `login` or `verify`, lookalike spellings of known brands (`telen0r`, `paypa1`), and more.
2. **Model.** A Random Forest (50 decision trees) trained in Python with scikit-learn gives the probability that the URL is phishing.
3. **Runs in the browser.** The trained trees are exported to `extension/model.json` and evaluated by a small JavaScript file (`extension/features.js`), so the extension works offline.
4. **Rules as a safety net.** Hand-written rules (fake brand sites, raw IP addresses, password fields on unknown sites) explain the verdict and can raise it, but never lower it. Official sites of known brands are trusted automatically.

The JavaScript is a port of the Python feature code. `tests/test_parity.py` checks that both give identical results, and the extension runs a self-test against Python's answers every time it starts (see the service worker console).

## Results

Evaluated on 10,000 held-out URLs from a 50,000-URL sample of the Kaggle "Malicious URLs dataset" (about 18% phishing). Recall is the share of real phishing that gets flagged. Precision is how often a flag is correct.

| Detector | Phishing caught (recall) | Flags that were correct (precision) | Legitimate sites wrongly flagged |
|---|---|---|---|
| My original hand-written rules (score 25+) | 13% | 32% | not measured |
| Random Forest, "Suspicious" alert (60%+) | 45% | 90% | 87 of 8,198 (about 1%) |
| Random Forest, "Likely phishing" alert (85%+) | 29% | 99% | 6 of 8,198 (0.07%) |

The two alert levels are a deliberate trade-off. Lower cutoffs catch more phishing but wrongly flag many more safe sites (a 25% cutoff would catch 81% but wrongly flag about 11% of legitimate sites, which is too noisy for daily browsing). The cutoffs are set in `train.py` (`THRESHOLDS`).

An earlier version of the model scored higher (71% recall at a 50% cutoff), but part of that came from shortcuts in the dataset, such as whether a URL started with `https://`. I removed those features because a browser always includes the scheme, so the shortcut would not carry over. The honest figure at the same 50% cutoff is 55%.

## Limitations (please read)

- **This is an educational project, not a security product.** Do not rely on it as your only protection.
- It was trained on **one public dataset**, so results may not carry over to everyday browsing. Some legitimate sites with long or unusual URLs can be flagged by mistake.
- **Precision will be lower in real life.** About 18% of the test URLs are phishing, but in everyday browsing phishing is far rarer, so the same false-alarm rate produces proportionally more wrong flags than the table suggests.
- It judges the **URL only**. It does not read the page's content, and a well-made phishing site on a clean-looking domain can slip through.
- The list of protected brands is small and focused on Pakistani services (Telenor, Jazz, Easypaisa, HBL, NayaPay and others) plus a few global ones.

## Future work

- Add character n-gram features (patterns inside the URL text) to catch more phishing.
- Add popular real-world websites as extra "safe" examples to reduce false alarms on long legitimate URLs.
- Evaluate on a second, independent dataset.
- Look at page content, not just the URL.
- Publish on the Chrome Web Store.

## Retrain the model yourself

```
pip install -r requirements.txt
python train.py data/malicious_phish.csv
```

Download `malicious_phish.csv` from Kaggle (search "Malicious URLs dataset") and put it in a `data/` folder. Training compares the original rules, Logistic Regression and Random Forest, then writes a fresh `extension/model.json`.

To try the rules-only demo in a web page: `streamlit run app.py`.

## Project structure

```
extension/        The Chrome extension (manifest, popup, background script, model.json)
train.py          Trains and compares models, exports the extension's model
features.py       URL -> numbers (Python version)
export_model.py   Converts the trained forest to JSON
detector.py       The original rule-based detector
app.py            Streamlit demo of the rule-based detector
tests/            Checks that the JavaScript matches the Python
```

## Privacy

Everything runs locally in your browser. The extension sends no URLs or any other data to any server.

## License

MIT, see the `LICENSE` file.
