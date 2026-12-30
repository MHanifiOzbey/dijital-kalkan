/* Vercel proxy: gizli anahtarlar eklentiye konulmaz. */
(() => {
  const API_BASE = 'https://scam-detector-maun.vercel.app';
  const MAX_ITEMS = 4;

  async function inspectCandidates(items, page) {
    const batch = items.slice(0, MAX_ITEMS).map(item => ({
      sourceIndex: item.sourceIndex,
      url: String(item.url).slice(0, 2048),
      text: String(item.text || '').slice(0, 160),
      localScore: Number(item.analysis?.score || 0),
      localLevel: String(item.analysis?.level || 'review'),
      localFindings: (item.analysis?.findings || []).slice(0, 6)
    }));
    if (!batch.length) return { results: [], scanned: 0, provider: 'none' };

    const response = await fetch(`${API_BASE}/api/extension-analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        page: {
          host: String(page?.host || '').slice(0, 253),
          title: String(page?.title || '').slice(0, 160)
        },
        links: batch
      }),
      cache: 'no-store',
      credentials: 'omit'
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || `Sunucu analizi başarısız (${response.status}).`);
    return {
      results: Array.isArray(payload.results) ? payload.results : [],
      scanned: Number(payload.scanned) || 0,
      deepSeekAnalyzed: Number(payload.deepSeekAnalyzed) || 0,
      skipped: Number(payload.skipped) || 0,
      provider: String(payload.provider || 'unknown'),
      scanner: String(payload.scanner || 'unknown'),
      warning: String(payload.warning || '')
    };
  }

  globalThis.ScamDetectorBackend = { inspectCandidates };
})();
