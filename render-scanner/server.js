import express from 'express';
import { chromium } from 'playwright';
import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';

const app = express();
const PORT = Number(process.env.PORT || 10000);
const MAX_BODY_BYTES = '16kb';
const NAVIGATION_TIMEOUT_MS = 20000;
const MAX_SCAN_MS = 30000;
const MAX_SCANS_PER_WINDOW = 3;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || 'https://dijital-kalkan-theta.vercel.app')
    .split(',').map(value => value.trim()).filter(Boolean)
);

app.disable('x-powered-by');
app.use(express.json({ limit: MAX_BODY_BYTES, strict: true }));
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && allowedOrigins.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  }
  if (req.method === 'OPTIONS') return res.sendStatus(origin && allowedOrigins.has(origin) ? 204 : 403);
  if (origin && !allowedOrigins.has(origin)) return res.status(403).json({ error: 'Bu site bu tarama servisini kullanmaya yetkili değil.' });
  next();
});
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  next();
});

const rateBuckets = new Map();
let scanInProgress = false;

function isPublicIp(address) {
  try {
    let parsed = ipaddr.parse(address);
    if (parsed.kind() === 'ipv6' && parsed.isIPv4MappedAddress()) parsed = parsed.toIPv4Address();
    return parsed.range() === 'unicast';
  } catch {
    return false;
  }
}

async function assertPublicHost(hostname) {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Yerel ağ veya localhost adresleri taranamaz.');
  }
  if (net.isIP(host)) throw new Error('IP adresleri doğrudan taramaya kabul edilmiyor; genel bir alan adı kullan.');
  let records;
  try {
    records = await dns.lookup(host, { all: true, verbatim: true });
  } catch {
    throw new Error('Alan adı DNS üzerinden çözümlenemedi.');
  }
  if (!records.length || records.some(record => !isPublicIp(record.address))) {
    throw new Error('Alan adı özel, yerel veya rezerve edilmiş bir IP adresine çözülüyor; tarama engellendi.');
  }
}

function validateUrl(raw) {
  if (typeof raw !== 'string' || raw.length < 8 || raw.length > 2048) throw new Error('Geçerli, en fazla 2048 karakterlik bir URL gir.');
  let target;
  try { target = new URL(raw); } catch { throw new Error('URL biçimi geçersiz. Tam adres gir (https://ornek.com gibi).'); }
  if (!['http:', 'https:'].includes(target.protocol)) throw new Error('Yalnızca HTTP veya HTTPS adresleri taranabilir.');
  if (!target.hostname || target.username || target.password) throw new Error('Sunucu adı eksik veya URL kullanıcı adı/şifre içeriyor.');
  if (target.port && !['80', '443'].includes(target.port)) throw new Error('Yalnızca standart HTTP/HTTPS portları taranabilir.');
  for (const key of target.searchParams.keys()) {
    if (/(token|auth|session|password|passwd|secret|api[_-]?key|access[_-]?token|code)/i.test(key)) {
      throw new Error('URL erişim anahtarı veya oturum bilgisi içerebilecek bir parametre taşıyor; gizli URL taranmadı.');
    }
  }
  target.hash = '';
  return target;
}

function checkRateLimit(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const ip = forwarded || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const recent = (rateBuckets.get(ip) || []).filter(time => now - time < RATE_WINDOW_MS);
  if (recent.length >= MAX_SCANS_PER_WINDOW) {
    rateBuckets.set(ip, recent);
    return false;
  }
  recent.push(now);
  rateBuckets.set(ip, recent);
  if (rateBuckets.size > 1000) {
    for (const [key, times] of rateBuckets) if (!times.some(time => now - time < RATE_WINDOW_MS)) rateBuckets.delete(key);
  }
  return true;
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'dijital-kalkan-render-scanner' }));

app.post('/api/scan', async (req, res) => {
  if (!checkRateLimit(req)) return res.status(429).json({ error: '10 dakika içinde en fazla 3 tarama yapılabilir. Daha sonra tekrar dene.' });
  if (scanInProgress) return res.status(429).json({ error: 'Tarayıcı şu anda başka bir bağlantıyı inceliyor. Biraz sonra tekrar dene.' });

  let target;
  try {
    target = validateUrl(req.body?.url);
    await assertPublicHost(target.hostname);
  } catch (error) {
    return res.status(400).json({ error: error.message });
  }

  scanInProgress = true;
  const startedAt = Date.now();
  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: [
        '--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
        '--disable-gpu', '--disable-extensions', '--disable-background-networking',
        '--disable-sync', '--disable-default-apps', '--no-first-run',
        '--disable-features=WebRtcHideLocalIpsWithMdns'
      ]
    });
    const context = await browser.newContext({
      acceptDownloads: false,
      serviceWorkers: 'block',
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      viewport: { width: 1280, height: 800 },
      userAgent: 'DijitalKalkan-RemoteScanner/1.0'
    });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    page.setDefaultNavigationTimeout(NAVIGATION_TIMEOUT_MS);

    let redirectCount = 0;
    let externalIframeCount = 0;
    let externalScriptCount = 0;
    let requestCount = 0;
    const initialHost = target.hostname.toLowerCase();

    // Her ağ isteğinde hedef host yeniden DNS kontrolünden geçirilir.
    // Yerel/özel IP'lere ve HTTP dışı protokollere giden istekler engellenir.
    await page.route('**/*', async route => {
      const request = route.request();
      const requestUrl = request.url();
      let parsed;
      try { parsed = new URL(requestUrl); } catch { return route.abort(); }
      if (!['http:', 'https:'].includes(parsed.protocol)) return route.abort();
      if (['media', 'font'].includes(request.resourceType())) return route.abort();
      try {
        await assertPublicHost(parsed.hostname);
      } catch {
        return route.abort('blockedbyclient');
      }
      requestCount++;
      if (request.isNavigationRequest() && parsed.hostname.toLowerCase() !== initialHost) redirectCount++;
      if (request.resourceType() === 'iframe' && parsed.hostname.toLowerCase() !== initialHost) externalIframeCount++;
      if (request.resourceType() === 'script' && parsed.hostname.toLowerCase() !== initialHost) externalScriptCount++;
      return route.continue();
    });

    let scanTimer;
    let response;
    try {
      response = await Promise.race([
        page.goto(target.toString(), { waitUntil: 'domcontentloaded', timeout: NAVIGATION_TIMEOUT_MS }),
        new Promise((_, reject) => {
          scanTimer = setTimeout(() => reject(new Error('Tarama 30 saniyelik güvenlik süresini aştı.')), MAX_SCAN_MS);
        })
      ]);
    } finally {
      clearTimeout(scanTimer);
    }

    // Sayfanın temel DOM sinyallerini al; form alanlarının değerleri veya kullanıcı verileri okunmaz.
    const pageData = await page.evaluate(() => {
      const title = document.title || '';
      const text = (document.body?.innerText || '').replace(/\s+/g, ' ').trim().slice(0, 700);
      return {
        title: title.slice(0, 200),
        textPreview: text,
        formCount: document.forms.length,
        passwordField: Boolean(document.querySelector('input[type="password"]')),
        externalIframeCount: [...document.querySelectorAll('iframe')].filter(el => {
          try { return new URL(el.src, location.href).origin !== location.origin; } catch { return false; }
        }).length,
        externalScriptCount: [...document.scripts].filter(el => el.src).filter(el => {
          try { return new URL(el.src, location.href).origin !== location.origin; } catch { return false; }
        }).length
      };
    });

    const finalUrl = page.url();
    const screenshotCaptured = false; // Ücretsiz planın bellek sınırı için ekran görüntüsü varsayılan olarak kapalı.
    const result = {
      submittedUrl: target.toString(),
      page: {
        finalUrl,
        title: pageData.title,
        status: response?.status() ?? null,
        loadTimeMs: Date.now() - startedAt,
        textPreview: pageData.textPreview
      },
      signals: {
        redirectCount,
        requestCount,
        formCount: pageData.formCount,
        passwordField: pageData.passwordField,
        externalIframeCount: Math.max(externalIframeCount, pageData.externalIframeCount),
        externalScriptCount: Math.max(externalScriptCount, pageData.externalScriptCount)
      },
      screenshotCaptured
    };

    await context.close();
    await browser.close();
    browser = null;
    return res.status(200).json(result);
  } catch (error) {
    console.error('Scan failed:', error?.message || error);
    return res.status(502).json({ error: error?.message || 'Tarayıcı incelemesi başarısız oldu.' });
  } finally {
    if (browser) await browser.close().catch(() => {});
    scanInProgress = false;
  }
});

app.use((error, _req, res, _next) => {
  if (error?.type === 'entity.too.large') return res.status(413).json({ error: 'İstek boyutu çok büyük.' });
  console.error('Request error:', error?.message || error);
  return res.status(400).json({ error: 'İstek işlenemedi.' });
});

app.listen(PORT, '0.0.0.0', () => console.log(`Dijital Kalkan scanner listening on 0.0.0.0:${PORT}`));
