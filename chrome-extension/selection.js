/* Yerel ön analizden sonra uzaktaki Playwright tarayıcısına gidecek küçük ve çeşitli örneklemi seçer. */
(() => {
  function registrableDomain(host) {
    return ScamDetectorAnalyzer.registrableDomain(host);
  }

  function selectDeepScanCandidates(analyzedLinks, maxItems = 4) {
    const max = Math.max(1, Math.min(4, Number(maxItems) || 4));
    const ranked = analyzedLinks.map((item, index) => ({ ...item, sourceIndex: index }))
      .filter(item => {
        try {
          const url = new URL(item.url);
          if (url.username || url.password) return false;
          const privateParam = [...url.searchParams.keys()].some(key =>
            /(token|auth|session|password|passwd|secret|api[_-]?key|access[_-]?token|oauth|state|nonce|signature|\bsid\b|ticket|code|email|phone|mobile|tel|address|username|user[_-]?id|customer|account[_-]?id|login_hint|identifier)/i.test(key)
          ) || [...url.searchParams.values()].some(value =>
            /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|(?:^|\D)\d{10,}(?:$|\D)/i.test(value)
          );
          let decodedPath = url.pathname;
          try { decodedPath = decodeURIComponent(url.pathname); } catch { /* malformed escapes are not decoded */ }
          const personalPath = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|(?:^|\D)\d{10,}(?:$|\D)/i.test(decodedPath);
          return !privateParam && !personalPath;
        } catch { return false; }
      })
      .sort((a, b) => {
        const rank = { danger: 4, suspicious: 3, review: 2, safe: 1 };
        return (rank[b.analysis?.level] || 0) - (rank[a.analysis?.level] || 0) ||
          (b.analysis?.score || 0) - (a.analysis?.score || 0) ||
          a.sourceIndex - b.sourceIndex;
      });

    const selected = [];
    const perDomain = new Map();
    const seen = new Set();
    for (const item of ranked) {
      if (selected.length >= max) break;
      if (seen.has(item.url)) continue;
      let domain;
      try { domain = registrableDomain(new URL(item.url).hostname); }
      catch { domain = item.url; }
      const count = perDomain.get(domain) || 0;
      if (count >= 2) continue;
      selected.push(item);
      seen.add(item.url);
      perDomain.set(domain, count + 1);
    }
    return selected;
  }

  globalThis.ScamDetectorSelection = { selectDeepScanCandidates };
})();
