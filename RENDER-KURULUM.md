# Scam Detector – Render Playwright tarayıcısı

Bu sürüm mevcut Vercel arayüzünü korur ve **Linki İzole Ortamda İncele** özelliğini Render üzerinde çalışan Playwright servisine bağlar. Gemini mesaj analizi (`api/gemini.js`) değiştirilmemiştir.

## Render ayarları

- Service type: Web Service
- Runtime: Docker
- Root Directory: `render-scanner`
- Dockerfile Path: `Dockerfile`
- Instance: Free (512 MB RAM sınırı; Chromium her sitede çalışmayabilir)
- Health Check Path: `/health`
- Environment: `ALLOWED_ORIGINS=https://scam-detector-maun.vercel.app`

Render servisinin canlı adresi şu an:

`https://Scam-Detector-scanner.onrender.com`

Ana `index.html` dosyasında `RENDER_SCANNER_URL` bu adrese ayarlanmıştır. Vercel GitHub entegrasyonu ile yeni commit otomatik yayınlanır.

## Bu sürümdeki güvenlik önlemleri

- Yalnızca HTTP/HTTPS, standart portlar; URL kullanıcı adı/parolası ve gizli token olabilecek sorgu parametreleri reddedilir.
- IP literal, localhost, yerel/ayrılmış alan adları ve özel/yerel/rezerve IP'lere çözümlenen DNS kayıtları reddedilir.
- İlk URL yanında sayfa alt istekleri de istek öncesinde DNS kontrolünden geçirilir.
- Service worker, indirme, açılır pencere, WebSocket, medya ve font istekleri kapatılır/engellenir.
- Tarama başına istek ve yönlendirme sayısı sınırlıdır; DNS, navigasyon ve toplam tarama zaman aşımı vardır.
- Tek tarama eşzamanlı çalışır; IP başına 10 dakikada en fazla 3 tarama kabul edilir.
- Form alanlarının değerleri okunmaz; yalnızca form sayısı ve parola alanı varlığı ölçülür.
- Sonuçlar diske kaydedilmez.

## Deploy

1. `render-scanner/server.js` ve `index.html` değişikliklerini Render servisine bağlı GitHub deposuna commit edin.
2. Render otomatik deploy etmiyorsa Manual Deploy → Deploy latest commit seçin.
3. `https://Scam-Detector-scanner.onrender.com/health` adresinde `ok: true` yanıtını doğrulayın.
4. Vercel deployment tamamlanınca canlı sitede genel ve zararsız bir test URL'si ile tarama yapın.

## Önemli güvenlik sınırları

Bu uygulama bir eğitim/prototip tarayıcısıdır; profesyonel malware sandbox'ı veya mutlak ağ izolasyonu değildir. DNS kontrolü istek öncesinde yapılır; DNS rebinding/TOCTOU riskini tek başına ortadan kaldırmaz. Render Free planında ağ katmanı egress firewall'ı yapılandırılmadığından, bilinmeyen veya hassas URL'leri taramayın. Daha güçlü güvenlik için tarayıcıyı ayrı bir ağ politikası/egress proxy arkasına almak gerekir.

Render Free servisleri hareketsizlikte uykuya geçebilir ve ilk istekte soğuk başlangıç yaşanabilir. 512 MB RAM, yoğun sayfalarda Chromium için yetersiz kalabilir.


## Chrome / Edge eklentisi DeepSeek API ayarı

Eklenti, `api/extension-analyze.js` uç noktasını çağırır. Vercel Project → Settings → Environment Variables içinde `DEEPSEEK_API_KEY` mevcut olmalı. Ayrıca `ALLOWED_EXTENSION_ORIGINS` değişkenine eklentinin kökenini ekleyin: `chrome-extension://<eklenti-kimliği>`. Edge ve Chrome kimlikleri farklıysa virgülle ayırın. Eklenti kimliği `edge://extensions` veya `chrome://extensions` → Scam Detector → Ayrıntılar ekranında görünür. Değişkeni ekledikten sonra Vercel deployment'ını yeniden başlatın/deploy edin.

Yeni API yalnızca POST ve OPTIONS kabul eder; origin allowlist, istek boyutu/bağlantı sayısı sınırı ve basit IP hız sınırı uygular. DeepSeek anahtarı hiçbir zaman eklenti dosyalarına konulmaz.
