# Scam Detector – Chrome / Edge Extension 1.1.0

## Kurulum
1. ZIP dosyasını çıkartın.
2. Chrome: `chrome://extensions`, Edge: `edge://extensions` sayfasını açın.
3. Geliştirici modunu açın.
4. `chrome-extension` klasörünü **Paketlenmemiş öğe yükle / Açılmışı yükle** ile seçin.

## Çalışma şekli
- Açık sekmedeki HTTP/HTTPS bağlantılarını toplar ve tekrarları ayıklar.
- `analyzer.js` ile URL işaretlerine dayalı yerel ön kontrol yapar.
- Yerel ön kontrolde işaretlenen en fazla 30 adayı, DeepSeek anahtarını tarayıcıya koymadan Vercel API uç noktasına gönderir.
- DeepSeek sonucu yerel bulgularla birlikte gösterilir. Sunucuya erişilemezse yerel sonuçlar korunur.
- DeepSeek veya yerel ön kontrol sonucu kesin güvenlik garantisi değildir.

## Backend ayarı zorunludur
Bu eklentinin DeepSeek bağlantısı için backend deposundaki `api/extension-analyze.js` dosyasının Vercel'e deploy edilmiş olması gerekir.

Vercel Project → Settings → Environment Variables bölümüne:
- `DEEPSEEK_API_KEY`: mevcut DeepSeek API anahtarı
- `ALLOWED_EXTENSION_ORIGINS`: eklentinin `chrome-extension://...` kökeni

Eklenti kökenini görmek için `edge://extensions` veya `chrome://extensions` sayfasında Scam Detector kartındaki **Ayrıntılar** bölümünü açın. Kimlik (ID) değerini şu biçimde yazın:
`chrome-extension://EKLENTI_KIMLIGI`

Kimlik değeri Chrome ve Edge'de farklı olabilir. İkisini de kullanacaksanız virgülle ayırın. Ortam değişkenini kaydettikten sonra Vercel'i yeniden deploy edin.

## Sınırlar
- DeepSeek'e tüm sayfa bağlantıları değil, yerel ön kontrolde risk sinyali bulunan en fazla 30 aday gönderilir. Bu maliyet ve veri aktarımını sınırlar; yerel ön kontrolün kaçırdığı bağlantılar DeepSeek'e gitmez.
- Bu özellik alan adı itibarı, WHOIS yaşı veya canlı zararlı yazılım veritabanı sorgusu yapmaz.
- URLScan / Playwright ile gerçek sayfa taraması bu sürümde otomatik tetiklenmez; ayrı tarama servisinin güvenli, kullanıcı onaylı akışına bağlanması sonraki adımdır.
- Gizli token veya oturum bilgisi içeren URL'leri taramayın.
