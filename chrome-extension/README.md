# Scam Detector - Chrome / Edge eklentisi v1.2.1

## Kurulum
1. ZIP dosyasını çıkarın.
2. Chrome için `chrome://extensions`, Edge için `edge://extensions` sayfasını açın.
3. Geliştirici modunu etkinleştirin.
4. Paketlenmemiş öğe yükle / Açılmışı yükle ile `chrome-extension` klasörünü seçin.

## Tarama nasıl çalışır?
- Açık sekmedeki HTTP/HTTPS bağlantıları toplanır ve tekrarları ayıklanır (en fazla 2.500).
- Bütün bağlantılar cihazda çalışan hafif URL ön analizinden geçer.
- Gizli oturum/erişim parametresi, e-posta veya telefon benzeri kişisel bilgi taşıyabilecek URL'ler uzak tarayıcıya gönderilmez.
- Yerel risk sinyallerine göre ve alan adı çeşitliliği gözetilerek en fazla 4 temsilî bağlantı Vercel API üzerinden Render Playwright servisine gönderilir.
- Playwright sayfayı yeni, çerezsiz bir tarayıcı bağlamında açar; yönlendirme, form, parola/OTP/ödeme alanı, marka uyumsuzluğu ve ilgili görünür metin sinyallerini toplar.
- Sınırlı teknik bulgular DeepSeek'e gönderilir ve sonuçlar eklentiye döner.

## Önemli sınırlamalar
- Bu sürüm sayfadaki her bağlantıyı uzaktan açmaz; en fazla 4 temsilî bağlantı derinlemesine incelenir. Binlerce bağlantının tamamını tek taramada açmak kaynak, süre ve kötüye kullanım açısından uygun değildir.
- Bağlantı sayısının büyük olması, hepsinin güvenli olduğu anlamına gelmez. Derin taranmayan bağlantılar yalnızca yerel ön analizden geçmiş olur.
- CAPTCHA, oturum gereksinimi, bot koruması, ağır JavaScript veya sunucu zaman aşımı nedeniyle sayfalar incelenemeyebilir. İncelenemeyen bağlantı güvenli sayılmaz; ek inceleme gerekir.
- Form değerleri, çerezler ve açık tarayıcı oturumu kopyalanmaz. Tarayıcı formları doldurmaz, göndermez ve dosya indirmelerini kabul etmez.
- Bu araç antivirüs veya tam kapsamlı zararlı yazılım sandbox'ı değildir; kesin güvenlik garantisi vermez.
