# Scam Detector v1.2.1 – Test raporu

## Çalıştırılan kontroller

- 19 yerel URL analiz senaryosu: başarılı.
- Uzaktan tarama aday seçimi: risk önceliği, alan adı çeşitliliği, kaynak indeksinin korunması ve hassas URL'lerin elenmesi başarılı.
- Mock Vercel API entegrasyon testi: izinli eklenti Origin kontrolü, Render'a paylaşımlı token gönderimi, Playwright sonuçlarının eşleştirilmesi, DeepSeek JSON yanıtının eşleştirilmesi ve Playwright yokken güvenli olmayan `safe` sonucuna düşmeme testi başarılı.
- JavaScript sözdizimi kontrolleri: başarılı.
- Manifest, package ve Vercel JSON yapılandırmaları: geçerli.

## Bu ortamda çalıştırılamayan kontroller

- Gerçek Render servisine bağlantı ve Chromium/Playwright uçtan uca testi yapılmadı. Bu işlem deploy sonrasında canlı servis üzerinde yapılmalı.
- Render tarayıcı güvenlik testleri `ipaddr.js` bağımlılığı kurulu olduğunda `npm run test:scanner-security` komutuyla ayrıca çalıştırılmalı. Bu çalışma ortamında paket kurulumu tamamlanamadığından bu testler burada çalıştırılamadı.
- Gerçek DeepSeek API anahtarıyla canlı istek yapılmadı. API akışı mock yanıtlarla test edildi.

## Kapsam ve bilinen sınırlar

- Her sayfadaki en fazla 2.500 benzersiz HTTP/HTTPS bağlantı yerel ön kontrolden geçer.
- Her tarama isteğinde risk önceliği ve alan adı çeşitliliği esas alınarak en fazla 4 temsilî bağlantı uzakta Playwright ile açılır. Bu, binlerce bağlantının hepsinin açıldığı anlamına gelmez.
- CAPTCHA, giriş gereksinimi, bot engeli, ağır sayfa kodu veya sunucu zaman aşımı nedeniyle sayfa incelenemeyebilir. Bu durum güvenli olarak değil, inceleme gerekli olarak raporlanır.
- Tarayıcı çerez veya oturum taşımaz; formları doldurmaz/göndermez, indirme kabul etmez. Sınırlı görünür metin kanıtları DeepSeek'e gönderilir; metindeki e-posta/telefon/uzun numaralar maskelenir.
- Uygulama seviyesindeki DNS/IP kontrolleri tek başına DNS rebinding/TOCTOU riskini tamamen ortadan kaldırmaz. Gerçek üretim kullanımı öncesinde Render worker için ağ katmanı egress firewall/proxy izolasyonu gerekir.
- Bu sistem antivirüs veya tam kapsamlı malware sandbox'ı değildir ve kesin güvenlik garantisi vermez.

Ayrıca API mock testi, hem eklenti analiz rotasında hem mevcut web asistanı rotasında güncel DeepSeek model kimliği `deepseek-flash` kullanıldığını kontrol eder.
