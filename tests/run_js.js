// Helper for test_parity.py: runs the extension's JavaScript on a list of URLs.
const fs = require("fs");
const path = require("path");
const { extractFeatures, predictUrl } = require(path.join(__dirname, "..", "extension", "features.js"));

const [urlsFile, modelFile] = process.argv.slice(2);
const urls = JSON.parse(fs.readFileSync(urlsFile, "utf8"));
const model = JSON.parse(fs.readFileSync(modelFile, "utf8"));
const out = urls.map((u) => ({ features: extractFeatures(u, model.config), p: predictUrl(model, u) }));
process.stdout.write(JSON.stringify(out));
