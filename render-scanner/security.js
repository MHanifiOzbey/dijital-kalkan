import net from 'node:net';
import ipaddr from 'ipaddr.js';

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.test', '.invalid', '.example'];

export function validateScanUrl(raw) {
  if (typeof raw !== 'string' || raw.length < 8 || raw.length > 2048) throw new Error('URL geçersiz veya 2048 karakterden uzun.');
  let target;
  try { target = new URL(raw); } catch { throw new Error('URL biçimi geçersiz. Tam adres gir (https://ornek.com gibi).'); }
  if (!['http:', 'https:'].includes(target.protocol)) throw new Error('Yalnızca HTTP/HTTPS bağlantıları taranabilir.');
  if (!target.hostname || target.username || target.password) throw new Error('Sunucu adı eksik veya URL kullanıcı bilgisi içeriyor.');
  if (target.port && !['80', '443'].includes(target.port)) throw new Error('Yalnızca standart HTTP/HTTPS portları taranabilir.');
  const host = target.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!host || !host.includes('.') || host === 'localhost' || BLOCKED_SUFFIXES.some(suffix => host.endsWith(suffix))) throw new Error('Yerel veya ayrılmış alan adları taranamaz.');
  if (net.isIP(host)) throw new Error('IP adresleri doğrudan taramaya kabul edilmiyor.');
  const sensitiveKey = /(token|auth|session|password|passwd|secret|api[_-]?key|access[_-]?token|oauth|state|nonce|signature|\bsid\b|ticket|code|email|phone|mobile|tel|address|username|user[_-]?id|customer|account[_-]?id|login_hint|identifier)/i;
  if ([...target.searchParams.keys()].some(key => sensitiveKey.test(key)) ||
      [...target.searchParams.values()].some(value => /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|(?:^|\D)\d{10,}(?:$|\D)/i.test(value))) {
    throw new Error('URL gizli erişim/oturum veya kişisel bilgi içerebilecek bir parametre taşıyor; tarama yapılmadı.');
  }
  let decodedPath = target.pathname;
  try { decodedPath = decodeURIComponent(target.pathname); } catch { /* keep encoded pathname */ }
  if (/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|(?:^|\D)\d{10,}(?:$|\D)/i.test(decodedPath)) {
    throw new Error('URL kişisel bilgi içerebilecek bir yol taşıyor; tarama yapılmadı.');
  }
  target.hash = '';
  return target;
}

export function isPublicIp(address) {
  try {
    let parsed = ipaddr.parse(address);
    if (parsed.kind() === 'ipv6' && parsed.isIPv4MappedAddress()) parsed = parsed.toIPv4Address();
    return parsed.range() === 'unicast';
  } catch {
    return false;
  }
}
