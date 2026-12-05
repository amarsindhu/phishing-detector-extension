function hasPasswordInput() {
  return document.querySelector('input[type="password"]') !== null;
}

function showPhishingBanner(reasons) {
  if (document.getElementById("local-phishing-warning-banner")) return;
  const banner = document.createElement("div");
  banner.id = "local-phishing-warning-banner";
  banner.style.cssText = "position:fixed;top:0;left:0;width:100%;z-index:2147483647;background:#B71C1C;color:#FFF;font-family:system-ui,sans-serif;padding:12px 18px;font-size:14px;display:flex;justify-content:space-between;align-items:center;box-shadow:0 2px 10px rgba(0,0,0,0.25);";
  const text = document.createElement("span");
  text.innerHTML = `<strong>Warning — Likely phishing:</strong> ${reasons.join(" • ")}`;
  const closeBtn = document.createElement("button");
  closeBtn.textContent = "Dismiss";
  closeBtn.style.cssText = "background:#FFF;color:#B71C1C;border:none;border-radius:6px;padding:4px 10px;font-weight:700;cursor:pointer;margin-left:12px;";
  closeBtn.onclick = () => banner.remove();
  banner.appendChild(text);
  banner.appendChild(closeBtn);
  document.body.prepend(banner);
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "GET_PAGE_SIGNALS") {
    sendResponse({ url: window.location.href, hasPasswordField: hasPasswordInput() });
  } else if (msg.type === "SHOW_WARNING_BANNER") {
    showPhishingBanner(msg.reasons || []);
  }
});
