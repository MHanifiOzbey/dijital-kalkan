import express from 'express';
import { chromium } from 'playwright';
import dns from 'node:dns/promises';
import net from 'node:net';
import ipaddr from 'ipaddr.js';

const app = express();
const PORT = Number(process.env.PORT || 10000);
const MAX_BODY_BYTES = '16kb';
const NAVIGATION_TIMEOUT_MS = 18000;
const TOTAL_SCAN_TIMEOUT_MS = 25000;
const DNS_TIMEOUT_MS = 3500;
const MAX_REQUESTS_PER_SCAN = 80;
const MAX_REDIRECTS = 8;
const MAX_SCANS_PER_WINDOW = 3;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || 'https://dijital-kalkan-theta.vercel.app')
    .split(',').map(value => value.trim()).filter(Boolean)
);

app.disable('x-powered-by');
// Render, uygulamanın önüne tek güvenilir proxy katmanı koyar.
app.set('trust proxy', 1);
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
  if (origin && !allowedOrigins.has(origin)) {
    return res.status(403).json({ error: 'Bu site bu tarama servisini kullanmaya yetkili değil.' });
  }
  next();
});
app.use((_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

const rateBuckets = new Map();
let scanInProgress = false;

function isPublicIp(address) {
  try {
    let parsed = ipaddr.parse(address);
    if (parsed.kind() === 'ipv6' && parsed.isIPv4MappedAddress()) parsed = parsed.toIPv4Address();
    // ipaddr.js sınıflandırması loopback, private, link-local, multicast,
    // CGNAT, dokümantasyon ve ayrılmış aralıkları unicast dışı bırakır.
    return parsed.range() === 'unicast';
  } catch {
    return false;
  }
}

function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })
  ]).finally(() => clearTimeout(timer));
}

async function assertPublicHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  const blockedSuffixes = ['.localhost', '.local', '.internal', '.home.arpa', '.test', '.invalid', '.example'];
  if (!host || host === 'localhost' || blockedSuffixes.some(suffix => host.endsWith(suffix))) {
    throw new Error('Yerel ağ veya ayrılmış alan adları taranamaz.');
  }
  if (net.isIP(host)) throw new Error('IP adresleri doğrudan taramaya kabul edilmiyor; genel bir alan adı kullan.');
  let records;
  try {
    records = await withTimeout(dns.lookup(host, { all: true, verbatim: true }), DNS_TIMEOUT_MS, 'DNS kontrolü zaman aşımına uğradı.');
  } catch (error) {
    if (error.message.includes('zaman aşımına')) throw error;
    throw new Error('Alan adı DNS üzerinden çözümlenemedi.');
  }
  if (!records.length || records.some(record => !isPublicIp(record.address))) {
    throw new Error('Alan adı özel, yerel veya rezerve edilmiş bir IP adresine çözülüyor; tarama engellendi.');
  }
}

function validateUrl(raw) {
  if (typeof raw !== 'string' || raw.length < 8 || raw.length > 2048) {
    throw new Error('Geçerli, en fazla 2048 karakterlik bir URL gir.');
  }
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
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const recent = (rateBuckets.get(ip) || []).filter(time => now - time < RATE_WINDOW_MS);
  if (recent.length >= MAX_SCANS_PER_WINDOW) {
    rateBuckets.set(ip, recent);
    return false;
  }
  recent.push(now);
  rateBuckets.set(ip, recent);
  if (rateBuckets.size > 1000) {
    for (const [key, times] of rateBuckets) {
      if (!times.some(time => now - time < RATE_WINDOW_MS)) rateBuckets.delete(key);
    }
  }
  return true;
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'dijital-kalkan-render-scanner' }));

app.post('/api/scan', async (req, res) => {
  if (!checkRateLimit(req)) {
    return res.status(429).json({ error: '10 dakika içinde en fazla 3 tarama yapılabilir. Daha sonra tekrar dene.' });
  }
  if (scanInProgress) {
    return res.status(429).json({ error: 'Tarayıcı şu anda başka bir bağlantıyı inceliyor. Biraz sonra tekrar dene.' });
  }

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
  let context;
  let totalTimer;
  try {
    browser = await chromium.launch({
      headless: true,
      args: [
        '--disable-dev-shm-usage', '--disable-gpu', '--disable-extensions',
        '--disable-background-networking', '--disable-sync', '--disable-default-apps',
        '--no-first-run', '--disable-features=WebRtcHideLocalIpsWithMdns,IsolateOrigins,site-per-process'
      ]
    });
    context = await browser.newContext({
      acceptDownloads: false,
      serviceWorkers: 'block',
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      permissions: [],
      viewport: { width: 1280, height: 800 },
      userAgent: 'DijitalKalkan-RemoteScanner/1.1'
    });
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    page.setDefaultNavigationTimeout(NAVIGATION_TIMEOUT_MS);

    let redirectCount = 0;
    let externalIframeCount = 0;
    let externalScriptCount = 0;
    let requestCount = 0;
    let blockedRequestCount = 0;
    const initialHost = target.hostname.toLowerCase();

    // Açılır pencereler kapatılır; tarama yalnızca verilen sekmeyle sınırlıdır.
    page.on('popup', popup => popup.close().catch(() => {}));
    // WebSocket bağlantıları tarama için gerekli değildir; dışarı veri aktarımını azaltmak için kapatılır.
    if (typeof page.routeWebSocket === 'function') {
      await page.routeWebSocket('**/*', socket => socket.close());
    }

    await page.route('**/*', async route => {
      const request = route.request();
      let parsed;
      try { parsed = new URL(request.url()); } catch {
        blockedRequestCount++;
        return route.abort();
      }
      if (!['http:', 'https:'].includes(parsed.protocol) || ['media', 'font'].includes(request.resourceType())) {
        blockedRequestCount++;
        return route.abort();
      }
      if (requestCount >= MAX_REQUESTS_PER_SCAN) {
        blockedRequestCount++;
        return route.abort('blockedbyclient');
      }
      try {
        await assertPublicHost(parsed.hostname);
      } catch {
        blockedRequestCount++;
        return route.abort('blockedbyclient');
      }
      if (request.isNavigationRequest() && parsed.hostname.toLowerCase() !== initialHost) {
        redirectCount++;
        if (redirectCount > MAX_REDIRECTS) {
          blockedRequestCount++;
          return route.abort('blockedbyclient');
        }
      }
      if (request.resourceType() === 'iframe' && parsed.hostname.toLowerCase() !== initialHost) externalIframeCount++;
      if (request.resourceType() === 'script' && parsed.hostname.toLowerCase() !== initialHost) externalScriptCount++;
      requestCount++;
      return route.continue();
    });

    totalTimer = setTimeout(() => {
      if (browser) browser.close().catch(() => {});
    }, TOTAL_SCAN_TIMEOUT_MS);

    const response = await withTimeout(
      page.goto(target.toString(), { waitUntil: 'domcontentloaded', timeout: NAVIGATION_TIMEOUT_MS }),
      TOTAL_SCAN_TIMEOUT_MS,
      'Tarama toplam süre sınırını aştı.'
    );

    const pageData = await withTimeout(page.evaluate(() => {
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
    }), 4000, 'Sayfa içeriği okunurken zaman aşımı oluştu.');

    const finalUrl = page.url();
    // Yönlendirme sonrası hedefi de kontrol et; yönlendirme özel ağa ulaşmadan önce route tarafından kesilir.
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
        blockedRequestCount,
        formCount: pageData.formCount,
        passwordField: pageData.passwordField,
        externalIframeCount: Math.max(externalIframeCount, pageData.externalIframeCount),
        externalScriptCount: Math.max(externalScriptCount, pageData.externalScriptCount)
      },
      screenshotCaptured: false,
      limitations: [
        'Bu tarama tam kapsamlı zararlı yazılım analizi değildir.',
        'DNS kontrolü istek öncesinde yapılır; bu uygulama tek başına ağ katmanı izolasyonu veya DNS rebinding saldırılarına karşı mutlak koruma garantisi vermez.'
      ]
    };
    return res.status(200).json(result);
  } catch (error) {
    console.error('Scan failed:', error?.message || error);
    return res.status(502).json({ error: error?.message || 'Tarayıcı incelemesi başarısız oldu.' });
  } finally {
    clearTimeout(totalTimer);
    if (context) await context.close().catch(() => {});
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

