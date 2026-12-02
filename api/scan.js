import { isIP } from "node:net";

const URLSCAN_API = "https://urlscan.io/api/v1";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Best-effort in-memory limiter. On serverless hosting this is not a substitute
// for a persistent rate limiter, but it prevents repeated clicks in one instance.
const requestsByIp = new Map();
const WINDOW_MS = 10 * 60 * 1000;
const MAX_SCANS_PER_WINDOW = 3;

function json(res, status, body) {
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  return res.status(status).json(body);
}

function getBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try {
      return JSON.parse(req.body);
    } catch {
      return {};
    }
  }
  return {};
}

function sameOrigin(req) {
  const origin = req.headers?.origin;
  const host = req.headers?.host;
  if (!origin || !host) return true;

  try {
    return new URL(origin).host.toLowerCase() === String(host).toLowerCase();
  } catch {
    return false;
  }
}

function validateTarget(raw) {
  if (typeof raw !== "string" || raw.length < 8 || raw.length > 2048) {
    return { error: "Geçerli, en fazla 2048 karakterlik bir bağlantı gir." };
  }

  let target;
  try {
    target = new URL(raw);
  } catch {
    return { error: "Bağlantı biçimi geçersiz. Tam URL gir (https://ornek.com gibi)." };
  }

  if (!["http:", "https:"].includes(target.protocol)) {
    return { error: "Yalnızca HTTP veya HTTPS bağlantıları taranabilir." };
  }
  if (!target.hostname || target.username || target.password) {
    return { error: "Sunucu adı eksik veya URL kullanıcı adı/şifre içeriyor." };
  }

  const hostname = target.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname.endsWith(".home") ||
    isIP(hostname) !== 0
  ) {
    return { error: "Yerel ağ, localhost veya IP adresleri taramaya kabul edilmiyor. Genel bir alan adı kullan." };
  }

  if (target.port && !["80", "443"].includes(target.port)) {
    return { error: "Yalnızca standart HTTP/HTTPS portları taranabilir." };
  }

  // Avoid accidentally sending URLs that commonly carry authentication secrets.
  for (const key of target.searchParams.keys()) {
    if (/(token|auth|session|password|passwd|secret|api[_-]?key|access[_-]?token|code)/i.test(key)) {
      return { error: "URL sorgu bölümünde oturum/erişim anahtarı olabilecek bir parametre var. Gizli bilgi içeren URL'leri tarama." };
    }
  }

  // A URL fragment is not sent to the website and is not needed for this scan.
  target.hash = "";
  return { url: target.toString() };
}

function checkRateLimit(req) {
  const forwarded = req.headers?.["x-forwarded-for"];
  const ip = (Array.isArray(forwarded) ? forwarded[0] : String(forwarded || "unknown"))
    .split(",")[0]
    .trim() || "unknown";

  const now = Date.now();
  const recent = (requestsByIp.get(ip) || []).filter(time => now - time < WINDOW_MS);

  if (recent.length >= MAX_SCANS_PER_WINDOW) {
    requestsByIp.set(ip, recent);
    return false;
  }

  recent.push(now);
  requestsByIp.set(ip, recent);

  // Keep the map small on warm function instances.
  if (requestsByIp.size > 500) {
    for (const [key, timestamps] of requestsByIp.entries()) {
      if (!timestamps.some(time => now - time < WINDOW_MS)) requestsByIp.delete(key);
    }
  }
  return true;
}

async function submitScan(req, res, apiKey) {
  if (!sameOrigin(req)) {
    return json(res, 403, { error: "Bu istek yalnızca Dijital Kalkan sitesi üzerinden yapılabilir." });
  }

  if (!checkRateLimit(req)) {
    return json(res, 429, { error: "Bu bağlantıdan kısa sürede çok fazla tarama istendi. 10 dakika sonra tekrar dene." });
  }

  const body = getBody(req);
  const target = validateTarget(body.url);
  if (target.error) return json(res, 400, { error: target.error });

  let providerResponse;
  try {
    providerResponse = await fetch(`${URLSCAN_API}/scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "API-Key": apiKey
      },
      body: JSON.stringify({
        url: target.url,
        visibility: "private",
        tags: ["dijital-kalkan"]
      }),
      signal: AbortSignal.timeout(15000)
    });
  } catch {
    return json(res, 502, { error: "İzole tarama servisine bağlanılamadı. Biraz sonra tekrar dene." });
  }

  const providerData = await providerResponse.json().catch(() => ({}));

  if (!providerResponse.ok) {
    if (providerResponse.status === 429) {
      return json(res, 429, { error: "URLScan ücretsiz tarama kotası veya hız sınırı dolmuş olabilir. Daha sonra tekrar dene." });
    }
    if (providerResponse.status === 401 || providerResponse.status === 403) {
      return json(res, 502, { error: "URLScan API anahtarı geçersiz veya tarama yetkisi bulunmuyor. Site yöneticisi URLSCAN_API_KEY ayarını kontrol etmeli." });
    }
    return json(res, 502, { error: providerData?.message || providerData?.description || "URLScan tarama isteğini kabul etmedi." });
  }

  const uuid = providerData.uuid;
  if (typeof uuid !== "string" || !UUID_RE.test(uuid)) {
    return json(res, 502, { error: "Tarama servisi geçerli bir tarama kimliği döndürmedi." });
  }

  return json(res, 202, {
    uuid,
    resultUrl: `https://urlscan.io/result/${uuid}/`,
    visibility: "private",
    submittedUrl: target.url
  });
}

async function getScanResult(req, res, apiKey) {
  if (!sameOrigin(req)) {
    return json(res, 403, { error: "Bu istek yalnızca Dijital Kalkan sitesi üzerinden yapılabilir." });
  }

  const requestUrl = new URL(req.url, `https://${req.headers?.host || "localhost"}`);
  const uuid = String(req.query?.uuid || requestUrl.searchParams.get("uuid") || "");

  if (!UUID_RE.test(uuid)) {
    return json(res, 400, { error: "Geçerli bir tarama kimliği gerekli." });
  }

  let providerResponse;
  try {
    providerResponse = await fetch(`${URLSCAN_API}/result/${uuid}/`, {
      headers: { "API-Key": apiKey },
      signal: AbortSignal.timeout(15000)
    });
  } catch {
    return json(res, 502, { error: "Tarama sonucu servisine bağlanılamadı." });
  }

  if (providerResponse.status === 404) {
    // urlscan.io uses 404 while the browser scan is still running.
    return json(res, 200, { pending: true });
  }
  if (providerResponse.status === 410) {
    return json(res, 410, { error: "Bu tarama sonucu artık mevcut değil." });
  }
  if (!providerResponse.ok) {
    if (providerResponse.status === 429) {
      return json(res, 429, { error: "Sonuç sorgulama kotası doldu. Biraz sonra tekrar dene." });
    }
    return json(res, 502, { error: "Tarama sonucu alınamadı." });
  }

  const data = await providerResponse.json().catch(() => null);
  if (!data) return json(res, 502, { error: "Tarama sonucu okunamadı." });

  const urlscanVerdict = data.verdicts?.urlscan || {};
  const brands = Array.isArray(urlscanVerdict.brands)
    ? urlscanVerdict.brands.map(item => typeof item === "string" ? item : item?.name).filter(Boolean)
    : [];

  const score = Number(urlscanVerdict.score);

  return json(res, 200, {
    pending: false,
    uuid,
    resultUrl: `https://urlscan.io/result/${uuid}/`,
    submittedUrl: data.task?.url || "",
    page: {
      finalUrl: data.page?.url || "",
      title: data.page?.title || "",
      domain: data.page?.domain || "",
      status: data.page?.status || "",
      ip: data.page?.ip || "",
      country: data.page?.country || ""
    },
    verdict: {
      score: Number.isFinite(score) ? score : null,
      categories: Array.isArray(urlscanVerdict.categories) ? urlscanVerdict.categories : [],
      brands
    }
  });
}

export default async function handler(req, res) {
  const apiKey = process.env.URLSCAN_API_KEY;

  if (!apiKey) {
    return json(res, 503, {
      error: "İzole tarama henüz etkin değil. Vercel projesinde URLSCAN_API_KEY ortam değişkeni tanımlanmalı."
    });
  }

  if (req.method === "POST") return submitScan(req, res, apiKey);
  if (req.method === "GET") return getScanResult(req, res, apiKey);

  res.setHeader("Allow", "GET, POST");
  return json(res, 405, { error: "Method not allowed" });
}
