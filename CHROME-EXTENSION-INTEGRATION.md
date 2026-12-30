# Chrome Extension + DeepSeek entegrasyonu

Bu paket iki parçayı içerir:
- `chrome-extension/`: tarayıcıya yüklenecek eklenti
- `api/extension-analyze.js`: Vercel üzerinde çalışacak DeepSeek proxy API'si

## Yayına alma sırası

1. Bu paketteki `api/extension-analyze.js` dosyasını, mevcut Dijital Kalkan GitHub deposundaki `api/` klasörüne ekleyin. Diğer dosyaları değiştirmeden önce mevcut depo yedeğini/commit'ini saklayın.
2. Vercel projesinde `DEEPSEEK_API_KEY` değişkeninin tanımlı olduğunu kontrol edin.
3. Eklentiyi Edge/Chrome'a yükleyin. Eklenti kartından Ayrıntılar'a girip **Kimlik** değerini kopyalayın.
4. Vercel → Project Settings → Environment Variables bölümünde `ALLOWED_EXTENSION_ORIGINS` değişkenini ekleyin. Değer: `chrome-extension://KIMLIK`. Birden fazla tarayıcı kimliği varsa virgülle ayırın.
5. Vercel'i yeniden deploy edin.
6. Eklenti `chrome-extension/` klasöründen yüklenmiş olmalı. Eski sürümün yerine bu klasörü yükleyin.

## Neden önce API deploy edilmeli?
Eklenti DeepSeek anahtarını içermez. DeepSeek çağrısı Vercel API üzerinden yapılır. API deploy edilmeden veya eklenti kimliği allowlist'e eklenmeden sunucu analizi 403/404 döndürür; yerel ön analiz yine çalışır.

## Veri ve limitler
- Sayfadaki bütün bağlantılar tarayıcıda yerel ön kontrolden geçer.
- Yalnızca yerel analizde risk sinyali bulunan en fazla 30 URL ve kısa bağlantı metni DeepSeek'e gönderilir.
- API anahtarı sunucuda kalır.
- Sunucu analizi kesin güvenlik garantisi değildir; yalnızca verilen URL metni ve heuristik bulgulara dayalı ikinci görüş sağlar.
- Playwright/URLScan otomatik olarak her bağlantıda çalıştırılmaz. Mevcut tarama servisinin dakikada/10 dakikada limitleri ve güvenlik sınırları nedeniyle ayrı, kullanıcı onaylı adım olarak tutulmalıdır.
