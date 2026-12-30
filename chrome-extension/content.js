(() => {
  if (window.__scamDetectorContentScriptLoaded) return;
  window.__scamDetectorContentScriptLoaded = true;
  const MAX_LINKS = 2500;

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type !== 'SCAM_DETECTOR_SCAN_LINKS') return;

    const seen = new Set();
    const links = [];
    for (const anchor of document.querySelectorAll('a[href]')) {
      if (links.length >= MAX_LINKS) break;
      let target;
      try { target = new URL(anchor.href, location.href); }
      catch { continue; }
      if (!['http:', 'https:'].includes(target.protocol)) continue;
      target.hash = '';
      const normalized = target.href;
      if (seen.has(normalized)) continue;
      seen.add(normalized);
      links.push({
        url: normalized,
        text: (anchor.innerText || anchor.getAttribute('aria-label') || '').trim().slice(0, 160),
        pageHost: location.hostname
      });
    }

    sendResponse({
      pageUrl: location.href,
      pageTitle: (document.title || location.hostname).slice(0, 160),
      links,
      truncated: document.querySelectorAll('a[href]').length > MAX_LINKS
    });
    return true;
  });
})();
