# Dijital Kalkan – Chrome eklentisi entegrasyonu

Bu depo artık iki kullanım biçimini içerir:

1. Mevcut web uygulaması (`index.html`, `api/`)
2. Chrome/Edge eklentisi (`chrome-extension/`)

Eklenti `Sayfadaki linkleri tara` dendiğinde bütün bağlantıları yerel ön kontrolden geçirir. Ardından en fazla dört temsilî bağlantı, Vercel'deki `api/extension-analyze.js` üzerinden Render Playwright tarayıcısına gönderilir. Playwright sayfayı uzaktan açar; sayfa sinyalleri DeepSeek'e yapılandırılmış veri olarak iletilir. Sonuçlar eklentiye döner.

## Önemli dosyalar

- `chrome-extension/`: Manifest V3 eklenti, arayüz, URL ön analiz ve backend istemcisi.
- `api/extension-analyze.js`: Eklentiyi doğrulayan, Render tarama servisini çağıran ve DeepSeek değerlendirmesini yapan Vercel API.
- `render-scanner/server.js`: Playwright sayfa inceleme servisi.
- `render-scanner/security.js`: URL kabul politikası ve IP sınıflandırması.
- `DEPLOYMENT-CHECKLIST-TR.md`: İlk kurulum ve güncelleme adımları.
- `CHANGELOG-v1.2.1.md`: Bu sürümün değişiklikleri.

## Başlangıç

Önce `DEPLOYMENT-CHECKLIST-TR.md` dosyasındaki Render ve Vercel ortam değişkenlerini ayarla. Gizli değerleri GitHub'a commit etme.

## Tarama kapsamı ve güvenlik

Sayfada bulunan HTTP/HTTPS bağlantılarının tamamı yerel URL ön kontrolünden geçer; uzak Playwright incelemesi her tıklamada en fazla dört temsilî bağlantı üzerinde yapılır. Aday seçimi yerel risk seviyesi ve alan adı çeşitliliğine göre yapılır. Böylece tarayıcı hizmetinin kaynakları sınırlanır; bu nedenle derin taranmayan bağlantılar güvenli olarak doğrulanmış sayılmaz.

Playwright ayrı, çerezsiz context'lerde açılır. Form doldurma/gönderme, indirme, popup, WebSocket, WebRTC ve gereksiz medya istekleri sınırlandırılır. Bu, tam malware sandbox'ı değildir; özellikle DNS rebinding riskine karşı üretim ortamında ayrıca ağ katmanı egress izolasyonu gerekir.
