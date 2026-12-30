# Dijital Kalkan + Scam Detector Chrome eklentisi v1.2.1

Bu belge kurulum sırasını tek yerde toplar. Kodda API anahtarı veya paylaşımlı gizli anahtar bulunmaz.

## 1. Önce paylaşımlı gizli anahtarı oluştur

Windows PowerShell veya terminalde şu komutu çalıştır:

```powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Ekrana 64 karakterlik bir değer yazılır. Bu değeri parola gibi sakla. Aynı değeri hem Render'a hem Vercel'e gireceksin. GitHub'a yazma, bu sohbet dışında kimseyle paylaşma.

## 2. Render ortam değişkeni

Render → `Scam-Detector-scanner` Web Service → Environment bölümüne gir:

- `SCANNER_SHARED_SECRET` = 1. adımda oluşturduğun 64 karakterlik değer
- `ALLOWED_ORIGINS` = `https://scam-detector-maun.vercel.app` (mevcutsa değiştirme)

Kaydet. Render servisini yeniden deploy et. Deploy tamamlanınca şu adresi aç:

`https://scam-detector-scanner.onrender.com/health`

JSON yanıtında `ok: true` ve `extensionBatchEnabled: true` görünmeli. `extensionBatchEnabled: false` ise Render gizli anahtarını kaydetmemişsin demektir.

## 3. Vercel ortam değişkenleri

Vercel → Scam Detector projesi → Settings → Environment Variables:

- `ALLOWED_EXTENSION_ORIGINS` = `chrome-extension://agcchabcbncalkbelkeibgcnahonbekp` (mevcut çalışan eklenti kimliğin; aynen koru)
- `RENDER_SCANNER_URL` = `https://scam-detector-scanner.onrender.com`
- `RENDER_SCANNER_TOKEN` = 1. adımda oluşturduğun aynı 64 karakterlik değer
- `DEEPSEEK_API_KEY` = mevcut değer; zaten tanımlıysa değiştirme

Bu değişkenleri Production ortamına ekle. Sonra projeyi yeniden deploy et.

## 4. GitHub'a kodları yerleştir

1. `dijital-kalkan-integrated-v1.2.1.zip` dosyasını bilgisayarında çıkart.
2. İçindeki proje dosyalarını mevcut GitHub deponun kök dizinine kopyala/commit et. ZIP'in içindeki üst klasörü ayrıca repo içine ikinci bir klasör olarak koyma.
3. Özellikle şu dosyalar aynı yolda olmalı:
   - `api/extension-analyze.js`
   - `render-scanner/server.js`
   - `render-scanner/security.js`
   - `render-scanner/Dockerfile`
   - `chrome-extension/` klasörünün tamamı
   - `vercel.json`
4. Var olan `index.html`, `api/gemini.js`, `api/scan.js` ve diğer proje dosyalarını silme. Paketteki dosyalar mevcut proje temel alınarak hazırlanmıştır.

GitHub'a commit geldikten sonra Vercel otomatik deploy etmelidir. Render servisi de `render-scanner` klasörünü takip ediyorsa yeni `server.js`, `security.js` ve Dockerfile ile yeniden deploy olmalı.

## 5. Eklentiyi güncelle – kimliği koru

Eklenti kimliği Vercel izin listesinde olduğu için klasör yolunu değiştirmemeye çalış:

1. Şu an Edge'e yüklediğin eski `chrome-extension` klasörünün bulunduğu klasörü aç.
2. Yeni ZIP'teki `chrome-extension` klasörünün içindeki dosyaları aynı eski klasörün üzerine kopyala ve dosyaların üzerine yaz.
3. `edge://extensions` sayfasını aç.
4. Scam Detector kartındaki yenile simgesine bas.
5. Eklenti kimliği değişmiş mi diye Ayrıntılar'dan kontrol et. Değiştiyse yeni `chrome-extension://...` kimliğini Vercel `ALLOWED_EXTENSION_ORIGINS` değişkenine yazıp yeniden deploy et.

## 6. Nasıl test edeceksin?

1. Normal bir web sayfası aç (ör. Wikipedia veya 9minecraft).
2. Eklentiye tıkla → `Sayfadaki linkleri tara`.
3. Eklenti bütün bağlantıları yerel ön kontrolden geçirir.
4. Yerel risk puanına göre en yüksek riskli ve farklı alan adlarından seçilen en fazla 4 bağlantı Render Playwright'ta açılır.
5. Playwright sayfa başlığını, yönlendirmeyi, form/parola/OTP/ödeme alanı işaretlerini ve ilgili görünür metin parçalarını inceler.
6. Yapılandırılmış bulgular DeepSeek'e gönderilir; sonuçlar eklentide listelenir.

Bu nedenle ekranda `Yerel bağlantı sayısı` binlerce olabilir ama `Derinlemesine incelenen` sayısı en fazla 4 olur. Bu bilinçli bir maliyet, hız ve kötüye kullanım sınırıdır; her linki açmak güvenli veya verimli değildir.

## 7. Hata mesajları ne demek?

- **403 izin listesinde değil:** Eklenti kimliği ile `ALLOWED_EXTENSION_ORIGINS` aynı değil.
- **503 RENDER_SCANNER_TOKEN:** Vercel değişkeni eksik veya 32 karakterden kısa.
- **Tarama servisi kimlik doğrulaması başarısız:** Vercel `RENDER_SCANNER_TOKEN` ile Render `SCANNER_SHARED_SECRET` aynı değil.
- **429 / tarayıcı meşgul:** Tarama limiti doldu veya Render başka bir sayfayı inceliyor; biraz sonra tekrar dene.
- **Playwright ulaşılamadı uyarısı:** DeepSeek URL ön kontrol bulgularını değerlendirmiş olabilir; ancak Playwright sayfayı açamadığı için sonuç `İnceleme gerekli` kalır. Render Logs ve `/health` kontrol edilir.
- **DeepSeek değerlendirilemedi:** Vercel `DEEPSEEK_API_KEY`, API kotası veya DeepSeek servisi kontrol edilmeli. Teknik Playwright bulguları yine gösterilebilir.

## 8. Test komutları

Proje kökünde Node.js yüklüyse:

```bash
npm test
```

Bu komut URL analiz testlerini, uzaktan tarama aday seçimi testlerini ve Vercel → Render → DeepSeek akışını taklit eden API entegrasyon testini çalıştırır. Scanner güvenlik testini ayrıca `render-scanner` bağımlılıkları kurulduktan sonra `node tests/scanner-security.test.mjs` ile çalıştır. Gerçek Render/DeepSeek canlı bağlantısını test etmez.


## Önemli sınırlar

- Eklenti 24 saat açık bilgisayar gerektirmez; Chrome/Edge açıkken kullanıcı tarama başlattığında çalışır.
- Playwright Render sunucusunda çalışır; bilgisayarında çalışmaz.
- Her web sayfasının en fazla dört temsilî linki derin taranır. Bu bir bütün-site crawler değildir.
- Bazı sayfalar bot engeli, CAPTCHA, giriş zorunluluğu, ağır JavaScript veya Render kaynak sınırı nedeniyle incelenemeyebilir. Böyle sonuçlar güvenli değil, `İnceleme gerekli` kabul edilir.
- Sayfanın sınırlı metin parçaları ve teknik sinyalleri DeepSeek'e gönderilir. Form alanı değerleri, çerezler ve kullanıcının açık tarayıcı oturumu gönderilmez. E-posta/telefon benzeri kişisel veri içerebilecek URL'ler uzak tarama öncesi elenir.
- DNS kontrolleri uygulama seviyesindedir; ağ katmanı egress izolasyonu olmadan bu sistemi profesyonel malware sandbox'ı olarak tanımlamayın.


Not: `ALLOWED_EXTENSION_ORIGINS` tarayıcı CORS kontrolüdür; tek başına kimlik doğrulama sayılmaz. Render uç noktasını asıl koruyan, Vercel ile Render arasında sunucuda saklanan `RENDER_SCANNER_TOKEN` / `SCANNER_SHARED_SECRET` eşleşmesidir. Vercel API için de küçük istek sınırı, URL adedi sınırı ve oran sınırlaması uygulanır.
