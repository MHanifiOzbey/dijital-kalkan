/* Backend bağlantısı. DeepSeek anahtarı kesinlikle eklentiye konulmaz. */
(() => {
  const API_BASE = 'https://scam-detector-maun.vercel.app';
  const MAX_ITEMS = 30;

  async function analyzeCandidates(items, page) {
    if (!items.length) return { results: [], skipped: 0 };
    const candidates = items.slice(0, MAX_ITEMS).map(item => ({
      url: String(item.url).slice(0, 2048),
      text: String(item.text || '').slice(0, 160),
      localScore: Number(item.analysis?.score || 0),
      localFindings: (item.analysis?.findings || []).slice(0, 6)
    }));

    const response = await fetch(`${API_BASE}/api/extension-analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        page: { host: String(page?.host || '').slice(0, 253), title: String(page?.title || '').slice(0, 160) },
        links: candidates
      }),
      cache: 'no-store'
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error || `Sunucu analizi başarısız (${response.status}).`);
    return { results: Array.isArray(data.results) ? data.results : [], skipped: Math.max(0, items.length - candidates.length) };
  }

  globalThis.ScamDetectorBackend = { analyzeCandidates };
})();
