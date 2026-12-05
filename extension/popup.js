function renderResult(data) {
  const iconEl = document.getElementById("statusIcon");
  const titleEl = document.getElementById("verdictTitle");
  const domainEl = document.getElementById("domainText");
  const listEl = document.getElementById("reasonsList");

  titleEl.textContent = data.verdict;
  domainEl.textContent = data.domain;

  if (data.verdict === "Likely phishing") {
    iconEl.style.backgroundColor = "#C62828"; iconEl.textContent = "✕";
    titleEl.style.color = "#B71C1C"; listEl.style.color = "#B71C1C";
  } else if (data.verdict === "Suspicious") {
    iconEl.style.backgroundColor = "#EF6C00"; iconEl.textContent = "!";
    titleEl.style.color = "#E65100"; listEl.style.color = "#E65100";
  } else {
    iconEl.style.backgroundColor = "#2E7D32"; iconEl.textContent = "✓";
    titleEl.style.color = "#1B5E20"; listEl.style.color = "#1B5E20";
  }

  let noteEl = document.getElementById("sourceNote");
  if (!noteEl) {
    noteEl = document.createElement("p");
    noteEl.id = "sourceNote";
    noteEl.style.cssText = "font-size:11px;color:#555;margin:10px 0 0;";
    document.body.appendChild(noteEl);
  }
  const notes = {
    "ml-local": "Checked by an ML model running inside your browser. Nothing leaves your computer.",
    "rules-only": "ML model could not load - using basic rules only"
  };
  noteEl.textContent = notes[data.source] || "";

  listEl.innerHTML = "";
  (data.reasons || []).forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = reason;
    listEl.appendChild(li);
  });
}

async function initPopup() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.url || !tab.url.startsWith("http")) {
    renderResult({
      verdict: "Looks OK",
      domain: "Browser internal page",
      reasons: ["No external website link to check"]
    });
    return;
  }

  let hasPasswordField = false;
  try {
    const pageInfo = await chrome.tabs.sendMessage(tab.id, { type: "GET_PAGE_SIGNALS" });
    if (pageInfo) hasPasswordField = Boolean(pageInfo.hasPasswordField);
  } catch (_err) {}

  chrome.runtime.sendMessage(
    { type: "ANALYZE_URL", url: tab.url, hasPasswordField },
    (response) => {
      if (response) renderResult(response);
    }
  );
}

initPopup();