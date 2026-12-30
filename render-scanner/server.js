import express from 'express';
import { chromium } from 'playwright';
import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';
import { validateScanUrl, isPublicIp } from './security.js';

const app = express();
const PORT = Number(process.env.PORT || 10000);
const MAX_BODY_BYTES = '24kb';
const PAGE_NAVIGATION_TIMEOUT_MS = 14000;
const PAGE_TOTAL_TIMEOUT_MS = 20000;
const DNS_TIMEOUT_MS = 3500;
const MAX_REQUESTS_PER_PAGE = 55;
const MAX_REDIRECTS_PER_PAGE = 6;
const MAX_BATCH_SIZE = 4;
const MAX_BATCHES_PER_WINDOW = 3;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const allowedOrigins = new Set(
  (process.env.ALLOWED_ORIGINS || 'https://scam-detector-maun.vercel.app')
    .split(',').map(value => value.trim()).filter(Boolean)
);

app.disable('x-powered-by');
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
  if (req.method === 'OPTIONS') return res.sendStatus(!origin || allowedOrigins.has(origin) ? 204 : 403);
  if (origin && !allowedOrigins.has(origin)) return res.status(403).json({ error: 'Bu kaynak tarama servisini kullanmaya yetkili değil.' });
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

const rateBuckets = new Map();
const dnsCache = new Map();
let scannerBusy = false;

function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(message)), ms); })
  ]).finally(() => clearTimeout(timer));
}

async function resolveAndCheckPublicHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host || host === 'localhost' || net.isIP(host) || ['.localhost', '.local', '.internal', '.home.arpa', '.test', '.invalid', '.example'].some(suffix => host.endsWith(suffix))) throw new Error('Yerel veya ayrılmış host engellendi.');
  const now = Date.now();
  const cached = dnsCache.get(host);
  if (cached && cached.expiresAt > now) return cached.addresses;

  let records;
  try {
    records = await withTimeout(dns.lookup(host, { all: true, verbatim: true }), DNS_TIMEOUT_MS, 'DNS denetimi zaman aşımına uğradı.');
  } catch (error) {
    if (String(error.message).includes('zaman aşımı')) throw error;
    throw new Error('Alan adı DNS üzerinden çözümlenemedi.');
  }
  if (!records.length || records.some(record => !isPublicIp(record.address))) {
    throw new Error('Alan adı özel, yerel veya rezerve edilmiş bir IP adresine çözülüyor; istek engellendi.');
  }
  const addresses = records.map(record => record.address);
  dnsCache.set(host, { addresses, expiresAt: now + 5000 });
  if (dnsCache.size > 1000) {
    for (const [key, value] of dnsCache) if (value.expiresAt <= now) dnsCache.delete(key);
  }
  return addresses;
}

function safeDisplayUrl(raw) {
  try {
    const url = new URL(raw);
    url.username = '';
    url.password = '';
    url.search = '';
    url.hash = '';
    return `${url.origin}${url.pathname}`.slice(0, 500);
  } catch { return ''; }
}

function classifyInspection(data) {
  const findings = [];
  let level = 'safe';
  const raise = (next, reason) => {
    const rank = { safe: 0, review: 1, suspicious: 2, danger: 3 };
    if (rank[next] > rank[level]) level = next;
    findings.push(reason);
  };
  const s = data.signals;
  if (data.scanStatus !== 'scanned') raise('review', 'Sayfa uzaktaki tarayıcı tarafından tam olarak açılamadı; sonuç belirsiz.');
  if (s.externalFormActionCount > 0 && (s.passwordField || s.paymentField || s.otpField)) {
    raise('danger', 'Parola/ödeme/doğrulama alanı içeren form, başka bir alan adına veri gönderebilecek şekilde yapılandırılmış.');
  } else if (s.passwordField && (s.brandMismatch || s.credentialRequestText)) {
    raise('suspicious', 'Sayfada parola alanı ve marka/kimlik doğrulama ile ilişkili ek işaretler bulundu.');
  } else if (s.passwordField || s.otpField) {
    raise('review', 'Sayfada parola veya tek kullanımlık kod alanı bulundu; bu tek başına kötü amaçlı olduğunu kanıtlamaz.');
  }
  if (s.paymentRequestText && s.urgencyText) raise('suspicious', 'Ödeme talebi ile aciliyet/baskı dili aynı sayfada birlikte bulundu.');
  if (s.brandMismatch) raise('suspicious', 'Sayfada bilinen bir markaya ait ifade bulundu ancak açılan alan adı bu marka ile eşleşmiyor.');
  if (s.redirectCount >= 4) raise('review', 'Sayfa açılırken çok sayıda yönlendirme gerçekleşti.');
  if (s.finalHostChanged) raise('review', 'Bağlantı açılırken farklı bir kayıtlı alan adına yönlendirildi.');
  if (s.protocolDowngrade) raise('review', 'HTTPS bağlantısı açılırken HTTP protokolüne düşürüldü.');
  if (s.downloadAttempted) raise('review', 'Sayfa tarama sırasında indirme başlatmayı denedi; indirme kabul edilmedi.');
  if (s.externalIframeCount >= 4) raise('review', 'Sayfada çok sayıda harici iframe bulundu; bu tek başına kötü amaçlılık kanıtı değildir.');
  if (s.urgencyText && s.credentialRequestText) raise('suspicious', 'Kimlik bilgisi talebi ile aciliyet/baskı dili birlikte bulundu.');
  return { level, findings: [...new Set(findings)] };
}


function registrableDomain(host) {
  const labels = String(host || '').toLowerCase().replace(/^www\./, '').split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const multiSuffixes = new Set(['co.uk', 'org.uk', 'com.au', 'net.au', 'co.jp', 'com.br', 'co.nz', 'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr']);
  return multiSuffixes.has(labels.slice(-2).join('.')) ? labels.slice(-3).join('.') : labels.slice(-2).join('.');
}

function sameKnownService(a, b) {
  const groups = [
    ['discord.com', 'discord.gg', 'discordapp.com'],
    ['youtube.com', 'youtu.be'],
    ['x.com', 'twitter.com'],
    ['steampowered.com', 'steamcommunity.com'],
    ['google.com', 'gmail.com', 'googleusercontent.com', 'googleapis.com'],
    ['paypal.com', 'paypal.me', 'paypalobjects.com']
  ];
  return groups.some(group => group.some(host => a === host || a.endsWith('.' + host)) && group.some(host => b === host || b.endsWith('.' + host)));
}

async function inspectPage(browser, rawUrl) {
  let context;
  const startedAt = Date.now();
  const target = validateScanUrl(rawUrl);
  await resolveAndCheckPublicHost(target.hostname);
  const initialHost = target.hostname.toLowerCase();
  const metrics = {
    requestCount: 0,
    blockedRequestCount: 0,
    redirectCount: 0,
    redirectHosts: [],
    popupBlockedCount: 0,
    downloadAttempted: false
  };

  try {
    context = await browser.newContext({
      acceptDownloads: false,
      serviceWorkers: 'block',
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      permissions: [],
      viewport: { width: 1280, height: 800 },
      userAgent: 'ScamDetector-SafePageInspector/1.2'
    });
    const page = await context.newPage();
    await context.addInitScript(() => {
      try { Object.defineProperty(window, 'RTCPeerConnection', { value: undefined, configurable: false }); } catch { /* best effort */ }
      try { Object.defineProperty(window, 'webkitRTCPeerConnection', { value: undefined, configurable: false }); } catch { /* best effort */ }
    });
    page.setDefaultTimeout(5000);
    page.setDefaultNavigationTimeout(PAGE_NAVIGATION_TIMEOUT_MS);
    page.on('popup', popup => {
      metrics.popupBlockedCount++;
      popup.close().catch(() => {});
    });
    page.on('download', () => { metrics.downloadAttempted = true; });
    if (typeof page.routeWebSocket === 'function') {
      await page.routeWebSocket('**/*', socket => socket.close());
    }

    await page.route('**/*', async route => {
      const request = route.request();
      let parsed;
      try { parsed = new URL(request.url()); }
      catch {
        metrics.blockedRequestCount++;
        return route.abort();
      }
      if (!['http:', 'https:'].includes(parsed.protocol) || (parsed.port && !['80', '443'].includes(parsed.port)) || ['image', 'media', 'font', 'object'].includes(request.resourceType())) {
        metrics.blockedRequestCount++;
        return route.abort('blockedbyclient');
      }
      if (metrics.requestCount >= MAX_REQUESTS_PER_PAGE) {
        metrics.blockedRequestCount++;
        return route.abort('blockedbyclient');
      }
      try { await resolveAndCheckPublicHost(parsed.hostname); }
      catch {
        metrics.blockedRequestCount++;
        return route.abort('blockedbyclient');
      }
      if (request.isNavigationRequest() && request.frame() === page.mainFrame() && request.redirectedFrom()) {
        metrics.redirectCount++;
        try { metrics.redirectHosts.push(new URL(request.url()).hostname.toLowerCase()); } catch { /* ignore */ }
        if (metrics.redirectCount > MAX_REDIRECTS_PER_PAGE) {
          metrics.blockedRequestCount++;
          return route.abort('blockedbyclient');
        }
      }
      metrics.requestCount++;
      return route.continue();
    });

    const response = await withTimeout(
      page.goto(target.toString(), { waitUntil: 'domcontentloaded', timeout: PAGE_NAVIGATION_TIMEOUT_MS }),
      PAGE_TOTAL_TIMEOUT_MS,
      'Sayfa taraması zaman sınırını aştı.'
    );
    // SPA sayfalarının ilk DOM değişikliklerini yakalamak için çok kısa bekleme.
    await page.waitForTimeout(700).catch(() => {});

    const pageData = await withTimeout(page.evaluate(() => {
      const title = (document.title || '').slice(0, 180);
      const bodyText = (document.body?.innerText || '').replace(/\s+/g, ' ').slice(0, 18000);
      const normalizedText = bodyText.toLowerCase();
      const host = location.hostname.toLowerCase();
      const suffixes = new Set(['co.uk', 'org.uk', 'com.au', 'net.au', 'co.jp', 'com.br', 'co.nz', 'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr']);
      const registered = value => {
        const labels = String(value || '').toLowerCase().replace(/^www\./, '').split('.').filter(Boolean);
        if (labels.length <= 2) return labels.join('.');
        const lastTwo = labels.slice(-2).join('.');
        return suffixes.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
      };
      const forms = [...document.forms].slice(0, 100);
      const pageRoot = registered(host);
      let externalFormActionCount = 0;
      for (const form of forms) {
        try {
          const action = new URL(form.getAttribute('action') || location.href, location.href);
          if (registered(action.hostname) !== pageRoot) externalFormActionCount++;
        } catch { externalFormActionCount++; }
      }
      const passwordField = Boolean(document.querySelector('input[type=\"password\"]'));
      const otpField = Boolean(document.querySelector('input[autocomplete*=\"one-time-code\" i], input[name*=\"otp\" i], input[id*=\"otp\" i], input[name*=\"verification\" i]'));
      const paymentField = Boolean(document.querySelector('input[autocomplete*=\"cc-\" i], input[name*=\"card\" i], input[id*=\"card\" i], input[name*=\"iban\" i], input[id*=\"iban\" i]'));
      const credentialRequestText = /password|passcode|one.time.code|verification code|otp|\bpin\b|şifre|parola|doğrulama kodu|sms kodu/i.test(normalizedText);
      const paymentRequestText = /credit card|debit card|bank account|wire transfer|iban|wallet address|kredi kartı|banka hesabı|havale|eft|ödeme yap/i.test(normalizedText);
      const urgencyText = /immediately|urgent|within 24 hours|account suspended|will be closed|act now|son 24 saat|hemen|acil|hesabınız kapatılacak|askıya alınacak|derhal/i.test(normalizedText);
      const brandDomains = {
        paypal: ['paypal.com'], google: ['google.com', 'googleapis.com', 'googleusercontent.com', 'gmail.com', 'youtube.com'],
        microsoft: ['microsoft.com', 'live.com', 'outlook.com', 'office.com'], apple: ['apple.com', 'icloud.com'],
        amazon: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.com.tr'], steam: ['steampowered.com', 'steamcommunity.com'],
        discord: ['discord.com', 'discord.gg', 'discordapp.com'], instagram: ['instagram.com'], facebook: ['facebook.com', 'fb.com', 'messenger.com'],
        netflix: ['netflix.com'], binance: ['binance.com'], coinbase: ['coinbase.com'], tiktok: ['tiktok.com']
      };
      const titleLower = title.toLowerCase();
      const titleBrand = Object.keys(brandDomains).find(brand => titleLower.includes(brand));
      const titleBrandOfficial = titleBrand ? brandDomains[titleBrand].some(domain => host === domain || host.endsWith('.' + domain)) : true;
      const brandMismatch = Boolean(titleBrand && !titleBrandOfficial && (passwordField || credentialRequestText));
      const externalIframeCount = [...document.querySelectorAll('iframe')].slice(0, 100).filter(frame => {
        try { return registered(new URL(frame.src, location.href).hostname) !== pageRoot; }
        catch { return false; }
      }).length;
      const externalScriptCount = [...document.scripts].slice(0, 200).filter(script => script.src).filter(script => {
        try { return registered(new URL(script.src, location.href).hostname) !== pageRoot; }
        catch { return false; }
      }).length;
      const externalLinkCount = [...document.querySelectorAll('a[href]')].slice(0, 2000).filter(anchor => {
        try { return registered(new URL(anchor.href, location.href).hostname) !== pageRoot; }
        catch { return false; }
      }).length;

      // Only short, relevant, visible text snippets are retained; form values and hidden DOM are never read.
      const marker = /password|passcode|one.time.code|verification|otp|pin|sign in|log in|login|verify|suspend|urgent|immediately|payment|credit card|bank account|iban|wallet|prize|claim|şifre|parola|doğrulama|hesap|acil|ödeme|kredi kartı|banka hesabı/ig;
      const evidence = [];
      let match;
      while ((match = marker.exec(bodyText)) && evidence.length < 5) {
        const from = Math.max(0, match.index - 70);
        const to = Math.min(bodyText.length, match.index + match[0].length + 90);
        let snippet = bodyText.slice(from, to).replace(/\s+/g, ' ').trim();
        snippet = snippet
          .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, '[e-posta]')
          .replace(/\b\d{12,19}\b/g, '[numara]')
          .replace(/(?:\+?\d[\d .()\-]{8,}\d)/g, '[telefon/numara]')
          .replace(/\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]){11,30}\b/gi, '[iban]')
          .replace(/https?:\/\/\S+/gi, '[url]')
          .slice(0, 180);
        if (snippet && !evidence.includes(snippet)) evidence.push(snippet);
      }
      return {
        title,
        evidence,
        signals: {
          formCount: forms.length,
          passwordField,
          otpField,
          paymentField,
          externalFormActionCount,
          credentialRequestText,
          paymentRequestText,
          urgencyText,
          titleBrand: titleBrand || '',
          brandMismatch,
          externalIframeCount,
          externalScriptCount,
          externalLinkCount
        }
      };
    }), 5000, 'Sayfa işaretleri okunurken zaman aşımı oluştu.');

    const finalUrl = safeDisplayUrl(page.url());
    let finalHost = '';
    try { finalHost = new URL(page.url()).hostname.toLowerCase(); } catch { /* ignore */ }
    const signals = {
      ...pageData.signals,
      requestCount: metrics.requestCount,
      blockedRequestCount: metrics.blockedRequestCount,
      redirectCount: metrics.redirectCount,
      redirectHosts: [...new Set(metrics.redirectHosts)].slice(0, 6),
      popupBlockedCount: metrics.popupBlockedCount,
      downloadAttempted: metrics.downloadAttempted,
      protocolDowngrade: target.protocol === 'https:' && (() => { try { return new URL(page.url()).protocol === 'http:'; } catch { return false; } })(),
      finalHostChanged: Boolean(finalHost && registrableDomain(finalHost) !== registrableDomain(initialHost) && !sameKnownService(initialHost, finalHost)),
      finalHost
    };
    const technical = classifyInspection({ scanStatus: 'scanned', signals });
    return {
      scanStatus: 'scanned',
      submittedUrl: safeDisplayUrl(target.toString()),
      finalUrl,
      title: pageData.title,
      evidence: pageData.evidence,
      httpStatus: response?.status() ?? null,
      loadTimeMs: Date.now() - startedAt,
      redirectCount: metrics.redirectCount,
      signals,
      technicalLevel: technical.level,
      findings: technical.findings
    };
  } finally {
    if (context) await context.close().catch(() => {});
  }
}

function fallbackInspection(rawUrl, error) {
  let safeUrl = '';
  try { safeUrl = safeDisplayUrl(new URL(rawUrl).toString()); } catch { /* ignore */ }
  return {
    scanStatus: 'inconclusive',
    submittedUrl: safeUrl,
    finalUrl: '',
    title: '',
    httpStatus: null,
    loadTimeMs: 0,
    redirectCount: 0,
    signals: {},
    technicalLevel: 'review',
    findings: [String(error?.message || 'Sayfa açılamadı.').slice(0, 250)]
  };
}

function rateLimit(req, max, overrideKey = '') {
  const key = String(overrideKey || req.ip || req.socket.remoteAddress || 'unknown');
  const now = Date.now();
  const recent = (rateBuckets.get(key) || []).filter(time => now - time < RATE_WINDOW_MS);
  if (recent.length >= max) {
    rateBuckets.set(key, recent);
    return false;
  }
  recent.push(now);
  rateBuckets.set(key, recent);
  if (rateBuckets.size > 1000) {
    for (const [ip, timestamps] of rateBuckets) if (!timestamps.some(time => now - time < RATE_WINDOW_MS)) rateBuckets.delete(ip);
  }
  return true;
}

function tokenIsValid(req) {
  const expected = Buffer.from(process.env.SCANNER_SHARED_SECRET || '', 'utf8');
  const supplied = Buffer.from(String(req.headers['x-scanner-token'] || ''), 'utf8');
  if (expected.length < 32 || supplied.length !== expected.length) return false;
  return crypto.timingSafeEqual(supplied, expected);
}

app.get('/health', (_req, res) => res.json({ ok: true, service: 'Scam-Detector-render-scanner', extensionBatchEnabled: Boolean(process.env.SCANNER_SHARED_SECRET) }));

// Existing website single-link scanner is retained for compatibility.
app.post('/api/scan', async (req, res) => {
  if (!rateLimit(req, 3)) return res.status(429).json({ error: '10 dakika içinde en fazla 3 tarama yapılabilir.' });
  if (scannerBusy) return res.status(429).json({ error: 'Tarayıcı şu anda başka bir bağlantıyı inceliyor. Biraz sonra dene.' });
  let target;
  try { target = validateScanUrl(req.body?.url); }
  catch (error) { return res.status(400).json({ error: error.message }); }
  scannerBusy = true;
  let browser;
  try {
    browser = await chromium.launch({ headless: true, args: ['--disable-dev-shm-usage', '--disable-gpu', '--no-first-run', '--disable-background-networking', '--disable-sync'] });
    const result = await inspectPage(browser, target.toString());
    return res.status(200).json({
      submittedUrl: result.submittedUrl,
      page: { finalUrl: result.finalUrl, title: result.title, status: result.httpStatus, loadTimeMs: result.loadTimeMs, textPreview: (result.evidence || []).join(' | ').slice(0, 700) },
      signals: result.signals,
      technicalLevel: result.technicalLevel,
      findings: result.findings,
      limitations: ['Bu tarama tam kapsamlı zararlı yazılım analizi veya güvenlik garantisi değildir.', 'Uygulama seviyesindeki DNS kontrolleri tek başına DNS rebinding riskini tamamen ortadan kaldırmaz; ayrıca ağ katmanı egress izolasyonu gerekir.']
    });
  } catch (error) {
    return res.status(502).json({ error: error.message || 'Tarayıcı incelemesi başarısız oldu.' });
  } finally {
    if (browser) await browser.close().catch(() => {});
    scannerBusy = false;
  }
});

// Private server-to-server batch endpoint. The shared secret is stored only in Render + Vercel env vars.
app.post('/api/extension-scan-batch', async (req, res) => {
  if (!process.env.SCANNER_SHARED_SECRET) return res.status(503).json({ error: 'Render tarafında SCANNER_SHARED_SECRET tanımlı değil.' });
  if (!tokenIsValid(req)) return res.status(403).json({ error: 'Tarama servisi kimlik doğrulaması başarısız.' });
  const clientKey = String(req.headers['x-scan-client-key'] || '').slice(0, 128);
  if (!clientKey || !/^[a-f0-9]{64}$/i.test(clientKey)) return res.status(400).json({ error: 'İstek istemci sınırı doğrulamasından geçemedi.' });
  if (!rateLimit(req, MAX_BATCHES_PER_WINDOW, clientKey)) return res.status(429).json({ error: 'Bu istemci için geçici tarama sınırına ulaşıldı.' });
  if (scannerBusy) return res.status(429).json({ error: 'Tarayıcı şu anda başka bir tarama yürütüyor. Biraz sonra tekrar dene.' });
  const urls = req.body?.urls;
  if (!Array.isArray(urls) || urls.length < 1 || urls.length > MAX_BATCH_SIZE) {
    return res.status(400).json({ error: `Bir istekte 1–${MAX_BATCH_SIZE} bağlantı gönderilebilir.` });
  }
  const validUrls = [];
  for (const raw of urls) {
    try { validUrls.push(validateScanUrl(raw).toString()); }
    catch (error) { validUrls.push({ invalid: true, message: error.message }); }
  }
  scannerBusy = true;
  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      args: ['--disable-dev-shm-usage', '--disable-gpu', '--no-first-run', '--disable-background-networking', '--disable-sync', '--disable-default-apps']
    });
    const results = [];
    for (const [index, target] of validUrls.entries()) {
      if (typeof target !== 'string') {
        results.push({ index, ...fallbackInspection('', new Error(target.message)) });
        continue;
      }
      try {
        const inspected = await inspectPage(browser, target);
        results.push({ index, ...inspected });
      } catch (error) {
        results.push({ index, ...fallbackInspection(target, error) });
      }
    }
    return res.status(200).json({ results, scanned: results.filter(item => item.scanStatus === 'scanned').length, count: results.length });
  } catch (error) {
    console.error('Extension batch scan error:', error?.message || error);
    return res.status(502).json({ error: 'İzole tarayıcı toplu incelemeyi tamamlayamadı.' });
  } finally {
    if (browser) await browser.close().catch(() => {});
    scannerBusy = false;
  }
});

app.use((error, _req, res, _next) => {
  if (error?.type === 'entity.too.large') return res.status(413).json({ error: 'İstek boyutu çok büyük.' });
  console.error('Request error:', error?.message || error);
  return res.status(400).json({ error: 'İstek işlenemedi.' });
});

app.listen(PORT, '0.0.0.0', () => console.log(`Scam Detector scanner listening on 0.0.0.0:${PORT}`));
