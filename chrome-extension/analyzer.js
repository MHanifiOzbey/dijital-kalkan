/* Scam Detector URL ön kontrol motoru. Bu motor alan adı itibarı sorgulamaz. */
(() => {
  const OFFICIAL = {
    paypal: ["paypal.com"], apple: ["apple.com", "icloud.com"], microsoft: ["microsoft.com", "live.com", "outlook.com"],
    google: ["google.com", "youtube.com", "youtu.be", "googleusercontent.com", "gmail.com"],
    facebook: ["facebook.com", "fb.com", "messenger.com"], instagram: ["instagram.com"], whatsapp: ["whatsapp.com", "whatsapp.net"],
    amazon: ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.com.tr"], netflix: ["netflix.com"], steam: ["steampowered.com", "steamcommunity.com"],
    binance: ["binance.com"], coinbase: ["coinbase.com"], discord: ["discord.com", "discord.gg", "discordapp.com"],
    tiktok: ["tiktok.com"], x: ["x.com", "twitter.com"], linkedin: ["linkedin.com"], github: ["github.com"],
    ziraat: ["ziraatbank.com.tr"], garanti: ["garantibbva.com.tr"], isbank: ["isbank.com.tr"], akbank: ["akbank.com"]
  };
  const BRAND_NAMES = Object.keys(OFFICIAL);
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly"]);
  const MULTI_SUFFIX = new Set(["co.uk", "org.uk", "com.au", "net.au", "co.jp", "com.br", "co.nz", "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr"]);
  const RISKY_TLDS = new Set(["zip", "mov", "click", "top", "work", "support", "country", "gq", "tk"]);
  const RISK_WORDS = /(?:login|log-in|signin|sign-in|verify|verification|password|wallet|payment|secure|account|bonus|prize|claim|gift|invoice|odeme|sifre|reset)/i;
  const BRAND_ALIASES = { x: ["twitter"], paypal: [], microsoft: ["office365", "office"], google: ["gmail", "youtube"] };

  function registrableDomain(host) {
    const labels = host.toLowerCase().replace(/^www\./, "").replace(/\.$/, "").split(".").filter(Boolean);
    if (labels.length <= 2) return labels.join(".");
    const suffix2 = labels.slice(-2).join(".");
    return MULTI_SUFFIX.has(suffix2) ? labels.slice(-3).join(".") : suffix2;
  }
  function isOfficial(host, brand) {
    return OFFICIAL[brand].some(domain => host === domain || host.endsWith(`.${domain}`));
  }
  function levenshtein(a, b) {
    const row = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      let prev = row[0]; row[0] = i;
      for (let j = 1; j <= b.length; j++) {
        const old = row[j];
        row[j] = Math.min(row[j] + 1, row[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
        prev = old;
      }
    }
    return row[b.length];
  }
  function decodeMaybe(value) {
    try { return decodeURIComponent(value.replace(/\+/g, " ")); } catch { return value; }
  }

  function analyzeLink(item) {
    const findings = [];
    let score = 0;
    const add = (points, reason) => { score += points; findings.push(reason); };
    let url;
    try { url = new URL(item.url); }
    catch { return { level: "danger", score: 9, findings: ["Bağlantı geçerli bir HTTP/HTTPS adresi olarak çözümlenemedi."] }; }
    if (!/^https?:$/.test(url.protocol)) return { level: "safe", score: 0, findings: [] };

    const host = url.hostname.toLowerCase().replace(/^www\./, "").replace(/\.$/, "");
    const reg = registrableDomain(host);
    const labels = host.split(".");
    const domainLabel = reg.split(".")[0] || host;
    const ip = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || host.startsWith("[");
    if (ip) add(5, "Bağlantı bir alan adı yerine doğrudan IP adresi kullanıyor.");
    if (url.username || url.password) add(8, "URL, gerçek hedefi gizlemek için kullanılabilecek kullanıcı bilgisi içeriyor.");
    if (host.includes("xn--")) add(4, "Alan adında Punycode var; benzer görünen karakterlerle taklit riski bulunabilir.");
    if (url.port && !["80", "443"].includes(url.port)) add(2, "Standart dışı bir bağlantı noktası kullanılıyor.");
    if (url.protocol === "http:") add(1, "Bağlantı HTTPS yerine şifrelenmemiş HTTP kullanıyor.");
    if (SHORTENERS.has(reg) || SHORTENERS.has(host)) add(2, "Kısaltılmış bağlantı gerçek hedefi gizliyor; yönlendirme hedefi ayrıca doğrulanmalı.");
    if (labels.length >= 5) add(1, "Alan adı olağandan fazla alt alan adı içeriyor.");
    const tld = labels.at(-1);
    if (RISKY_TLDS.has(tld)) add(1, `.${tld} uzantısı tek başına kanıt değildir ancak ek inceleme gerektirebilir.`);

    // Marka tespiti yalnızca kayıtlı alan adında yapılır; path/query/@ kullanıcı adı değildir.
    // Resmî alan adları ve alt alan adları muaf tutulur.
    for (const brand of BRAND_NAMES) {
      const aliases = [brand, ...(BRAND_ALIASES[brand] || [])];
      if (isOfficial(host, brand)) continue;
      const embedded = aliases.find(name => name.length >= 4 && domainLabel.includes(name));
      if (embedded) {
        add(5, `Kayıtlı alan adı '${embedded}' markasını içeriyor ancak markanın bilinen resmî alan adı değil.`);
        break;
      }
      const officialRoot = OFFICIAL[brand][0].split(".")[0];
      if (domainLabel.length >= 5 && Math.abs(domainLabel.length - officialRoot.length) <= 2 && levenshtein(domainLabel, officialRoot) <= 1) {
        add(5, `Kayıtlı alan adı '${brand}' markasının yazımına çok benziyor; taklit olabilir.`);
        break;
      }
    }

    const hostRiskWords = host.split(/[.-]/).filter(part => RISK_WORDS.test(part));
    if (hostRiskWords.length) add(Math.min(3, hostRiskWords.length), `Alan adında giriş/doğrulama/ödeme temalı ifade var: ${[...new Set(hostRiskWords)].slice(0, 3).join(", ")}.`);

    // Görünen metin URL ise hedef alan adıyla karşılaştır.
    const visible = (item.text || "").trim();
    if (/^(https?:\/\/|www\.)/i.test(visible)) {
      try {
        const shown = new URL(visible.startsWith("www.") ? `https://${visible}` : visible);
        if (shown.hostname.toLowerCase().replace(/^www\./, "") !== host) add(4, "Görünen bağlantı metni ile gerçek hedef alan adı farklı.");
      } catch { /* metin tam URL değil */ }
    }

    // Yaygın yönlendirme parametrelerini çözüp harici hedef arar.
    for (const [key, raw] of url.searchParams.entries()) {
      if (!/^(url|u|target|dest|destination|redirect|redirect_uri|continue|return|next|to)$/i.test(key)) continue;
      const value = decodeMaybe(raw);
      if (!/^https?:\/\//i.test(value)) continue;
      try {
        const target = new URL(value);
        const targetHost = target.hostname.toLowerCase().replace(/^www\./, "");
        if (targetHost && targetHost !== host && !targetHost.endsWith(`.${host}`)) {
          add(3, `Bağlantı başka bir alan adına yönlendirme hedefi taşıyor (${targetHost}).`);
          break;
        }
      } catch { /* bozuk parametreyi yok say */ }
    }

    // Sadece yol/query içinde marka adı geçmesi risk oluşturmaz.
    const level = score >= 8 ? "danger" : score >= 3 ? "suspicious" : "safe";
    return { level, score, findings: [...new Set(findings)] };
  }

  globalThis.ScamDetectorAnalyzer = { analyzeLink, registrableDomain };
})();
