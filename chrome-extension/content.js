(() => {
  if (window.__scamDetectorContentScriptLoaded) return;
  window.__scamDetectorContentScriptLoaded = true;

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type !== "SCAM_DETECTOR_SCAN_LINKS") return;

    const seen = new Set();
    const links = [];

    for (const anchor of document.querySelectorAll("a[href]")) {
      let url;
      try {
        url = new URL(anchor.href, location.href);
      } catch {
        continue;
      }

      if (!["http:", "https:"].includes(url.protocol)) continue;
      url.hash = "";
      const normalized = url.href;
      if (seen.has(normalized)) continue;
      seen.add(normalized);

      links.push({
        url: normalized,
        text: (anchor.innerText || anchor.getAttribute("aria-label") || "").trim().slice(0, 180),
        pageHost: location.hostname
      });
    }

    sendResponse({
      pageUrl: location.href,
      pageTitle: document.title || location.hostname,
      links
    });
    return true;
  });
})();
