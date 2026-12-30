/*
 * Scam Detector URL ön analiz motoru.
 * Yalnızca URL biçimini inceler; domain reputation veya sayfa içeriği doğrulamaz.
 */
(() => {
  const OFFICIAL_DOMAINS = [
    'paypal.com', 'paypal.me', 'paypalobjects.com', 'apple.com', 'icloud.com', 'microsoft.com', 'live.com', 'outlook.com',
    'office.com', 'office365.com', 'microsoftonline.com', 'google.com', 'googleusercontent.com', 'googleapis.com',
    'gmail.com', 'youtube.com', 'youtu.be', 'facebook.com', 'fb.com', 'messenger.com',
    'instagram.com', 'whatsapp.com', 'whatsapp.net', 'amazon.com', 'amazon.co.uk',
    'amazon.de', 'amazon.com.tr', 'netflix.com', 'steampowered.com', 'steamcommunity.com',
    'binance.com', 'coinbase.com', 'discord.com', 'discord.gg', 'discordapp.com',
    'tiktok.com', 'x.com', 'twitter.com', 'linkedin.com', 'github.com', 'githubusercontent.com',
    'ziraatbank.com.tr', 'garantibbva.com.tr', 'isbank.com.tr', 'akbank.com'
  ];
  const BRANDS = [
    { name: 'PayPal', roots: ['paypal'], domains: ['paypal.com'] },
    { name: 'Google', roots: ['google', 'g00gle', 'gmail', 'youtube'], domains: ['google.com', 'googleapis.com', 'googleusercontent.com', 'gmail.com', 'youtube.com', 'youtu.be'] },
    { name: 'Microsoft', roots: ['microsoft', 'micros0ft', 'office365', 'office'], domains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'office365.com'] },
    { name: 'Apple', roots: ['apple'], domains: ['apple.com', 'icloud.com'] },
    { name: 'Amazon', roots: ['amazon', 'amaz0n'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.com.tr'] },
    { name: 'Steam', roots: ['steam', 'ste am'], domains: ['steampowered.com', 'steamcommunity.com'] },
    { name: 'Discord', roots: ['discord', 'disc0rd'], domains: ['discord.com', 'discord.gg', 'discordapp.com'] },
    { name: 'Instagram', roots: ['instagram'], domains: ['instagram.com'] },
    { name: 'Facebook', roots: ['facebook'], domains: ['facebook.com', 'fb.com', 'messenger.com'] },
    { name: 'Netflix', roots: ['netflix'], domains: ['netflix.com'] },
    { name: 'Binance', roots: ['binance'], domains: ['binance.com'] },
    { name: 'Coinbase', roots: ['coinbase'], domains: ['coinbase.com'] },
    { name: 'TikTok', roots: ['tiktok'], domains: ['tiktok.com'] },
    { name: 'X', roots: ['twitter'], domains: ['x.com', 'twitter.com'] },
    { name: 'LinkedIn', roots: ['linkedin'], domains: ['linkedin.com'] },
    { name: 'GitHub', roots: ['github'], domains: ['github.com', 'githubusercontent.com'] },
    { name: 'Ziraat Bankası', roots: ['ziraat'], domains: ['ziraatbank.com.tr'] },
    { name: 'Garanti BBVA', roots: ['garanti', 'garantibbva'], domains: ['garantibbva.com.tr'] },
    { name: 'İş Bankası', roots: ['isbank'], domains: ['isbank.com.tr'] },
    { name: 'Akbank', roots: ['akbank'], domains: ['akbank.com'] }
  ];
  const SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
    'cutt.ly', 'rb.gy', 'shorturl.at', 'tiny.cc', 'rebrand.ly', 'lnkd.in', 'youtu.be'
  ]);
  const MULTI_SUFFIX = new Set([
    'co.uk', 'org.uk', 'com.au', 'net.au', 'co.jp', 'com.br', 'co.nz', 'com.tr',
    'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'co.in', 'com.mx', 'com.sg'
  ]);
  const REVIEW_TLDS = new Set(['zip', 'mov', 'click', 'top', 'work', 'support', 'country', 'gq', 'tk']);
  const HOST_RISK_TERMS = /(?:login|log-in|signin|sign-in|verify|verification|password|wallet|payment|secure|account|bonus|prize|claim|gift|invoice|odeme|sifre|reset|update)/i;
  const REDIRECT_KEYS = /^(?:url|u|target|dest|destination|redirect|redirect_uri|continue|return|next|to)$/i;

  function registrableDomain(host) {
    const clean = String(host || '').toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    const labels = clean.split('.').filter(Boolean);
    if (labels.length <= 2) return labels.join('.');
    const lastTwo = labels.slice(-2).join('.');
    return MULTI_SUFFIX.has(lastTwo) ? labels.slice(-3).join('.') : lastTwo;
  }

  function isSubdomainOf(host, domain) {
    return host === domain || host.endsWith(`.${domain}`);
  }

  function levenshtein(a, b) {
    const row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let previous = row[0];
      row[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const old = row[j];
        row[j] = Math.min(row[j] + 1, row[j - 1] + 1, previous + (a[i - 1] === b[j - 1] ? 0 : 1));
        previous = old;
      }
    }
    return row[b.length];
  }

  function decodeMaybe(value) {
    try { return decodeURIComponent(String(value).replace(/\+/g, ' ')); }
    catch { return String(value); }
  }

  function isIpLiteral(host) {
    return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || /^\[[0-9a-f:]+\]$/i.test(host);
  }

  function analyzeLink(item) {
    const findings = [];
    let score = 0;
    const add = (points, reason) => {
      score += points;
      findings.push(reason);
    };

    let url;
    try { url = new URL(String(item?.url || '')); }
    catch {
      return { level: 'danger', score: 10, findings: ['Bağlantı geçerli bir URL olarak çözümlenemedi.'] };
    }
    if (!['http:', 'https:'].includes(url.protocol)) {
      return { level: 'review', score: 2, findings: ['Bu bağlantı türü otomatik web taramasına uygun değil.'] };
    }

    const host = url.hostname.toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
    const registrable = registrableDomain(host);
    const registeredLabel = registrable.split('.')[0] || host;
    const labels = host.split('.');

    if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) add(4, 'Bağlantı yerel veya dahili bir alan adına işaret ediyor.');
    if (url.username || url.password) add(10, 'URL içinde gerçek hedefi gizlemek için kullanılabilecek kullanıcı bilgisi bulunuyor.');
    if (isIpLiteral(host)) add(3, 'Bağlantı alan adı yerine doğrudan IP adresi kullanıyor; ek doğrulama gerekli.');
    if (host.includes('xn--')) add(4, 'Alan adında Punycode bulunuyor; benzer görünen karakterlerle taklit riski olabilir.');
    if (url.port && !['80', '443'].includes(url.port)) add(3, 'Standart dışı bir bağlantı noktası kullanılıyor.');
    if (url.protocol === 'http:') add(1, 'Bağlantı HTTPS yerine şifrelenmemiş HTTP kullanıyor; bu tek başına dolandırıcılık kanıtı değildir.');
    if (SHORTENERS.has(host) || SHORTENERS.has(registrable)) add(2, 'Kısaltılmış bağlantı gerçek hedefi gizliyor; yönlendirme hedefi ayrıca incelenmeli.');
    if (labels.length >= 5) add(1, 'Alan adı çok sayıda alt alan adı içeriyor; tek başına kötü niyet kanıtı değildir.');
    if (REVIEW_TLDS.has(labels.at(-1))) add(1, `.${labels.at(-1)} uzantısı tek başına tehlike kanıtı değildir; ek kontrol gerekebilir.`);

    const officialDomain = OFFICIAL_DOMAINS.some(domain => isSubdomainOf(host, domain));
    if (!officialDomain) {
      for (const brand of BRANDS) {
        const deceptiveOfficialString = brand.domains.some(domain => host.includes(domain) && !isSubdomainOf(host, domain));
        const registeredLabels = registrable.split('.');
        const suffixLabelCount = registeredLabels.length;
        const subdomainParts = labels.slice(0, Math.max(0, labels.length - suffixLabelCount));
        const brandInSubdomain = subdomainParts.some(part => brand.roots.some(root => part === root || part.includes(root)));
        const exactOrEmbedded = brand.roots.find(root => root.length >= 4 && registeredLabel.includes(root));
        const canonicalRoot = brand.roots[0];
        const looksLikeTypo = registeredLabel.length >= 5 &&
          Math.abs(registeredLabel.length - canonicalRoot.length) <= 2 &&
          levenshtein(registeredLabel, canonicalRoot) <= 1;
        if (deceptiveOfficialString || exactOrEmbedded || brandInSubdomain || looksLikeTypo) {
          add(5, `Kayıtlı alan adı ${brand.name} markasını çağrıştırıyor ancak bilinen resmî alan adlarından biri değil.`);
          break;
        }
      }
    }

    const hostParts = host.split(/[.-]/).filter(Boolean);
    const matchedTerms = [...new Set(hostParts.filter(part => HOST_RISK_TERMS.test(part)))];
    if (matchedTerms.length) add(Math.min(2, matchedTerms.length), `Alan adında giriş/doğrulama/ödeme temalı ifade var: ${matchedTerms.slice(0, 3).join(', ')}.`);

    const visible = String(item?.text || '').trim();
    if (/^(?:https?:\/\/|www\.)/i.test(visible)) {
      try {
        const shown = new URL(visible.startsWith('www.') ? `https://${visible}` : visible);
        const shownHost = shown.hostname.toLowerCase().replace(/^www\./, '');
        if (shownHost !== host) add(4, 'Görünen bağlantı metni ile gerçek hedef alan adı farklı.');
      } catch { /* görünür metin URL olarak çözümlenemedi */ }
    }

    const sensitiveKeyPattern = /(token|auth|session|password|passwd|secret|api[_-]?key|access[_-]?token|oauth|state|nonce|signature|\bsid\b|ticket|code|email|phone|mobile|tel|address|username|user[_-]?id|customer|account[_-]?id|login_hint|identifier)/i;
    const sensitiveKeys = [...url.searchParams.keys()].filter(key => sensitiveKeyPattern.test(key));
    const personalQueryValue = [...url.searchParams.values()].some(value => /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|(?:^|\D)\d{10,}(?:$|\D)/i.test(value));
    if (sensitiveKeys.length || personalQueryValue) add(2, 'URL oturum/erişim veya kişisel bilgi içerebilecek sorgu parametresi taşıyor; gizlilik için uzak tarayıcıya gönderilmez.');

    for (const [key, raw] of url.searchParams.entries()) {
      if (!REDIRECT_KEYS.test(key)) continue;
      const value = decodeMaybe(raw);
      if (!/^https?:\/\//i.test(value)) continue;
      try {
        const target = new URL(value);
        const targetHost = target.hostname.toLowerCase().replace(/^www\./, '');
        if (targetHost && targetHost !== host && !targetHost.endsWith(`.${host}`)) {
          add(2, `URL başka bir alan adına yönlendirme hedefi içeriyor (${targetHost}); gerçek yönlendirme ayrıca doğrulanmalı.`);
          break;
        }
      } catch { /* geçersiz parametre */ }
    }

    const level = score >= 9 ? 'danger' : score >= 5 ? 'suspicious' : score >= 2 ? 'review' : 'safe';
    return { level, score, findings: [...new Set(findings)] };
  }

  globalThis.ScamDetectorAnalyzer = { analyzeLink, registrableDomain };
})();
