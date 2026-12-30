const WINDOW_MS = 10 * 60 * 1000;
const MAX_REQUESTS = 12;
const buckets = new Map();

function allowedOrigins() {
  return String(process.env.ALLOWED_EXTENSION_ORIGINS || '')
    .split(',').map(value => value.trim()).filter(Boolean);
}

function send(res, status, body) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  return res.status(status).json(body);
}

function cors(req, res) {
  const origin = req.headers?.origin || '';
  const allowed = allowedOrigins();
  if (!origin || !allowed.includes(origin)) return false;
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  return true;
}

function rateLimit(req) {
  const key = String(req.headers?.['x-forwarded-for'] || 'unknown').split(',')[0].trim();
  const now = Date.now();
  const recent = (buckets.get(key) || []).filter(time => now - time < WINDOW_MS);
  if (recent.length >= MAX_REQUESTS) return false;
  recent.push(now);
  buckets.set(key, recent);
  return true;
}

function parseBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  if (typeof req.body === 'string') {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return {};
}

export default async function handler(req, res) {
  if (!cors(req, res)) return send(res, 403, { error: 'Bu eklenti kaynağı analiz API’sini kullanmaya yetkili değil. ALLOWED_EXTENSION_ORIGINS ayarını kontrol edin.' });
  if (req.method === 'OPTIONS') return res.status(204).end();
  if (req.method !== 'POST') return send(res, 405, { error: 'Yalnızca POST desteklenir.' });
  if (!rateLimit(req)) return send(res, 429, { error: 'Çok fazla analiz isteği. Bir süre sonra tekrar deneyin.' });

  const apiKey = process.env.DEEPSEEK_API_KEY;
  if (!apiKey) return send(res, 500, { error: 'Sunucuda DEEPSEEK_API_KEY tanımlı değil.' });

  const body = parseBody(req);
  if (!Array.isArray(body.links) || body.links.length < 1 || body.links.length > 30) {
    return send(res, 400, { error: 'Bir istekte 1–30 bağlantı analiz edilebilir.' });
  }

  const links = [];
  for (const [index, item] of body.links.entries()) {
    if (!item || typeof item.url !== 'string' || item.url.length > 2048) continue;
    let url;
    try { url = new URL(item.url); } catch { continue; }
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password) continue;
    links.push({
      index,
      url: url.toString(),
      text: String(item.text || '').slice(0, 160),
      localScore: Math.max(0, Math.min(20, Number(item.localScore) || 0)),
      localFindings: Array.isArray(item.localFindings) ? item.localFindings.slice(0, 6).map(x => String(x).slice(0, 240)) : []
    });
  }
  if (!links.length) return send(res, 400, { error: 'Geçerli bağlantı bulunamadı.' });

  const page = {
    host: String(body.page?.host || '').slice(0, 253),
    title: String(body.page?.title || '').slice(0, 160)
  };
  const system = `Sen bir URL güvenlik triyaj asistanısın. Yalnızca verilen URL, bağlantı metni ve yerel bulgulara dayan. Web sitesini ziyaret ettiğini, DNS/itibar/zararlı yazılım kontrolü yaptığını iddia etme. Resmî servislerin bilinen URL biçimlerini yalnızca URL metni üzerinden değerlendir; alan adının gerçekten o kuruma ait olduğuna dair dış doğrulama yoksa kesin güvenli deme. Parola/ödeme/hesap temalı yol tek başına kanıt değildir. Kısaltıcı veya belirsiz hedefi 'suspicious' değil, 'review' olarak işaretle. Çıktı SADECE JSON olsun: {"results":[{"index":0,"level":"safe|review|suspicious|danger","reason":"Türkçe, kısa, kanıta bağlı açıklama"}]}. Her girdi için tam bir sonuç üret. `;
  const user = `Açık sayfa: ${JSON.stringify(page)}\nBağlantılar: ${JSON.stringify(links)}`;

  try {
    const upstream = await fetch('https://api.deepseek.com/chat/completions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${apiKey}` },
      body: JSON.stringify({
        model: 'deepseek-chat',
        messages: [{ role: 'system', content: system }, { role: 'user', content: user }],
        response_format: { type: 'json_object' },
        temperature: 0.1
      }),
      signal: AbortSignal.timeout(25000)
    });
    const payload = await upstream.json().catch(() => ({}));
    if (!upstream.ok) return send(res, 502, { error: payload?.error?.message || 'DeepSeek analiz isteği başarısız.' });
    const raw = payload?.choices?.[0]?.message?.content;
    let parsed;
    try { parsed = JSON.parse(raw); } catch { return send(res, 502, { error: 'DeepSeek geçerli JSON döndürmedi.' }); }
    const allowedLevels = new Set(['safe', 'review', 'suspicious', 'danger']);
    const results = Array.isArray(parsed.results) ? parsed.results.map(item => ({
      index: Number(item.index),
      level: allowedLevels.has(item.level) ? item.level : 'review',
      reason: String(item.reason || 'Model açıklama üretmedi.').slice(0, 500)
    })).filter(item => Number.isInteger(item.index) && item.index >= 0 && item.index < links.length) : [];
    return send(res, 200, { results, analyzed: links.length, provider: 'DeepSeek' });
  } catch (error) {
    console.error('Extension DeepSeek analysis failed:', error?.message || error);
    return send(res, 502, { error: 'DeepSeek servisine ulaşılamadı. Yerel ön analiz sonuçları korunuyor.' });
  }
}
