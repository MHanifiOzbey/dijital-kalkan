# Dijital Kalkan — İzole bağlantı taraması

Bu yama, mevcut ana sayfaya **“Linki İzole Ortamda İncele”** düğmesini ekler ve URLScan.io'nun uzaktaki tarayıcı ortamına URL gönderir. Tarama, kullanıcının bilgisayarında açılmaz.

## Paketteki dosyalar

- `index.html`: Manuel analiz alanına tarama düğmesi ve sonuç gösterimi eklenmiştir.
- `api/scan.js`: URLScan API'sine sunucu tarafında bağlanan Vercel Serverless Function.

Mevcut `api/gemini.js` ve `package.json` dosyalarına dokunulmaz.

## Ücretsiz çalışma

URLScan'in Free API planı aylık $0 olarak listeleniyor. Güncel fiyat sayfasında Free plan için günde 50 private scan ve 10.000 sonuç sorgusu kotası gösteriliyor. Kotalar değişebilir; 429 yanıtı kota/hız sınırının dolduğunu belirtir.

Bu uygulama `visibility: "private"` gönderir. URLScan'in açıklamasına göre private taramalar yalnızca hesabın sahibine görünür. Buna rağmen URL üçüncü taraf tarama servisine gönderilir; gizli/oturum anahtarı içeren URL'leri taramayın.

API kullanımı için URLScan hesabından bir API anahtarı oluşturulmalıdır:
1. https://urlscan.io/ adresinde ücretsiz hesap açın.
2. Settings & API bölümünden API key oluşturun.
3. Anahtarı GitHub'a yazmayın ve `api/scan.js` dosyasına koymayın.
4. Vercel projesinde Environment Variables bölümüne `URLSCAN_API_KEY` adıyla ekleyin.
5. Hem Preview hem Production ortamlarını seçin; ardından ilgili deployment'ı yeniden oluşturun.

## GitHub'a yükleme yolu

Bu projede Vercel'in Root Directory ayarı `dijital-kalkan-main` klasörünü gösteriyorsa, dosyalar şu yerlere gitmelidir:

- `dijital-kalkan-main/index.html` (mevcut dosyanın üzerine)
- `dijital-kalkan-main/api/scan.js` (yeni dosya)

`api/gemini.js` dosyasını silmeyin veya değiştirmeyin.

## Gereken yayın koşulu

GitHub'a kod göndermek tek başına yeterli değildir:
- Vercel Production Branch (çoğunlukla `main`) yeni kodu deploy etmelidir.
- `URLSCAN_API_KEY` Vercel ortam değişkeninde tanımlanmalıdır.

Vercel projesinin Environment Variables ayarına erişiminiz yoksa, site yöneticisi bu anahtarı eklemelidir. Anahtarı kaynak koda koyarak bu gereksinimi aşmaya çalışmayın.

## Güvenlik sınırları

- Tarama varsayılan olarak private gönderilir.
- `localhost`, yerel alan adları ve IP adresi biçimindeki URL'ler reddedilir.
- URL'de yaygın oturum/erişim anahtarı parametreleri saptanırsa tarama reddedilir.
- Bu örnek, bellek içi sınırlama uygular; sunucusuz ortamda bu, güçlü ve kalıcı bir kötüye kullanım önleme sistemi değildir.
- URLScan, sayfayı uzaktaki gerçek bir tarayıcıyla ziyaret eder ve tarama sırasında sayfa/istek/DOM gibi gözlemler üretir. Bu bir garanti veya kesin kötü amaçlı yazılım analizi değildir. Sonuçta bulgu çıkmaması bağlantının güvenli olduğunu kanıtlamaz.
