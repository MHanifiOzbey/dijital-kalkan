# Dijital Kalkan – Render Playwright tarayıcısı

Bu ekleme, mevcut Vercel arayüzündeki **“Linki İzole Ortamda İncele”** düğmesini URLScan.io yerine Render'da çalışan Playwright servisine bağlar. `api/gemini.js` ve Gemini analiz akışı değiştirilmedi.

## 1) Render servisini oluştur

1. Render Dashboard → **New → Web Service**.
2. GitHub deposu olarak güncellediğin kendi deponu/fork'unu seç.
3. Branch: değişiklikleri gönderdiğin dal (ör. `main`).
4. **Root Directory:** `render-scanner`
5. **Language:** `Docker`
6. **Dockerfile Path:** `Dockerfile`
7. **Instance Type:** `Free`
8. **Health Check Path:** `/health`
9. Environment Variables bölümüne ekle:
   - `ALLOWED_ORIGINS` = `https://dijital-kalkan-theta.vercel.app`
   - `NODE_ENV` = `production`
10. Create Web Service / Deploy.

> Root Directory `render-scanner` olmalı; böylece Docker build context içinde doğru `package.json` ve `server.js` dosyaları bulunur.

## 2) Vercel arayüzünü Render'a bağla

Deploy tamamlanınca Render servisinin `https://....onrender.com` adresini kopyala.

Ana klasördeki `index.html` içinde şu satırı bul:

```js
const RENDER_SCANNER_URL = "https://YOUR-RENDER-SERVICE.onrender.com";
```

`YOUR-RENDER-SERVICE` bölümünü Render'ın verdiği gerçek adresle değiştir. Sonra `index.html` dosyasını GitHub deposuna gönder. Vercel otomatik deploy ettiğinde düğme Render API'sine istek gönderecek.

## 3) Servisi test et

Render servis adresinin sonuna `/health` ekleyerek aç:

`https://....onrender.com/health`

Beklenen cevap:

```json
{"ok":true,"service":"dijital-kalkan-render-scanner"}
```

Sonra Vercel sitesinde genel bir test URL'si girip **Linki İzole Ortamda İncele** düğmesini dene.

## Teknik notlar ve sınırlar

- Render Free web servisleri 15 dakika gelen istek almazsa uykuya geçer; sonraki ilk istekte yaklaşık bir dakikalık soğuk başlangıç olabilir. Ücretsiz servisler ayda 750 instance saatini paylaşır.
- Free instance 512 MB RAM ile sınırlıdır. Chromium bazı sitelerde bu sınırı aşabilir; bellek yetersizliği nedeniyle servis yeniden başlarsa ücretsiz planda her URL'nin taranması garanti edilemez.
- Servis her seferinde tek tarama kabul eder ve IP başına 10 dakikada en fazla 3 tarama uygular.
- Yerel/özel IP'lere, IP literal adreslerine ve standart dışı portlara giden istekler engellenir; tarayıcı alt istekleri de kontrol edilir.
- Çıktı teknik gözlemler sunar (son URL, başlık, HTTP durumu, sayfa metni önizlemesi ve bazı DOM işaretleri). Bu sonuçlar tek başına güvenli/zararlı kararı veya kesin risk puanı değildir.
- Bu, eğitim/prototip amaçlı bir uzak tarayıcıdır; profesyonel malware analiz sandbox'ı veya kusursuz ağ izolasyonu yerine geçmez. Gizli, oturum anahtarı içeren veya kişisel veri barındıran URL'leri göndermeyin.
- Render Free dosya sistemi kalıcı değildir. Uygulama tarama sonuçlarını diske kaydetmez.
