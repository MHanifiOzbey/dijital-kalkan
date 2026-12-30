# Render Playwright tarayıcısı – v1.2.1

Bu servis Chrome/Edge eklentisinden gelen seçilmiş bağlantıları sunucu tarafında, geçici Playwright tarayıcı bağlamlarında açar. Kullanıcının bilgisayarında sürekli çalışan bir süreç gerekmez.

## Render Web Service ayarları

- Root Directory: `render-scanner`
- Runtime: Docker
- Dockerfile Path: `Dockerfile`
- Health Check Path: `/health`
- `ALLOWED_ORIGINS`: `https://scam-detector-maun.vercel.app` (mevcut değer korunmalı)
- `SCANNER_SHARED_SECRET`: Vercel'deki `RENDER_SCANNER_TOKEN` ile birebir aynı, en az 32 karakterlik rastgele gizli değer.

`SCANNER_SHARED_SECRET` GitHub'a veya kaynak koda yazılmaz. Render → Environment bölümüne eklenir.

## Uç noktalar

- `GET /health`: Servisin ayakta olduğunu bildirir.
- `POST /api/scan`: Mevcut web sitesinin tek bağlantı taraması; geriye dönük uyumluluk için korunmuştur.
- `POST /api/extension-scan-batch`: Yalnızca Vercel backend'inin `x-scanner-token` başlığıyla çağırabileceği özel toplu tarama ucu. Tek istekte en fazla 4 URL kabul eder.

## Tarama sınırları

Her URL için yeni bir tarayıcı context'i oluşturulur. Çerez/kullanıcı oturumu aktarılmaz. Sayfa JavaScript'i çalıştırılabilir; ancak açılır pencereler kapatılır, indirmeler kabul edilmez, service worker ve WebSocket bağlantıları engellenir. Resim/medya/font/object istekleri ve standart dışı portlar engellenir. WebRTC API yüzeyi de en iyi gayretle devre dışı bırakılır. Sayfa isteği sayısı, yönlendirme sayısı ve süre sınırlıdır.

Tarayıcı form alanlarına veri girmez, butonlara basmaz ve formları göndermez. Form değerlerini okumaz. Yalnızca görünür sayfa metninden sınırlı, ilgili birkaç kanıt parçası çıkarır; e-posta, uzun numara, IBAN benzeri değerler ve URL'ler maskelenir.

## Güvenlik sınırı

Uygulama DNS çözümlemesini kontrol eder ve her ağ isteğinde tekrar kontrol yaparak özel/yerel/rezerve IP'lere giden istekleri engellemeye çalışır. Ancak bu uygulama seviyesindeki kontroller tek başına DNS rebinding/TOCTOU riskini tamamen ortadan kaldırmaz. Gerçek üretim ortamında tarayıcı worker ayrıca ağ katmanı egress firewall/proxy ile özel ağlara ve metadata adreslerine erişemeyecek şekilde izole edilmelidir. Bu servis tam kapsamlı malware sandbox'ı veya güvenlik garantisi değildir.

Render Free servisi uykuya geçebilir; ilk istekte soğuk başlangıç yaşanabilir. Ücretsiz kaynaklarda Chromium bazı ağır sayfalarda zaman aşımına uğrayabilir. Tarayıcı aynı anda tek toplu işi yürütür ve istemci başına 10 dakikada 3 toplu tarama sınırı uygular.
