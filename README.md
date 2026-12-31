# Scam Detector – Chrome / Edge Güvenlik Eklentisi v1.2.1

## Proje hakkında

Scam Detector, ziyaret edilen web sayfalarındaki bağlantıları inceleyerek şüpheli veya risk taşıyabilecek adresleri kullanıcıya göstermeyi amaçlayan bir Chrome ve Microsoft Edge eklentisidir. Amacı; kullanıcıların bir sayfadaki bağlantıları tek tek açmak zorunda kalmadan olası kimlik avı, sahte giriş sayfası, şüpheli yönlendirme ve marka taklidi işaretlerini fark etmelerine yardımcı olmaktır.

Eklenti, bağlantıları önce tarayıcı içinde hızlı bir URL ön kontrolünden geçirir. Ardından uygun görülen sınırlı sayıdaki temsilî bağlantı, backend üzerinden Render üzerinde çalışan Playwright tarayıcısına gönderilir. Playwright bağlantıları yeni ve çerezsiz bir tarayıcı oturumunda açarak sayfanın yönlendirme ve içerik özelliklerine ilişkin teknik bulgular toplar. Bu bulgular DeepSeek tarafından değerlendirilir ve analiz sonuçları eklenti arayüzünde gösterilir.

Scam Detector bir antivirüs veya tam kapsamlı zararlı yazılım analiz sistemi değildir. Sonuçlar güvenlik değerlendirmesine yardımcı olur; hiçbir bağlantının kesin olarak güvenli olduğunu garanti etmez.

## Nasıl çalışır?

1. Kullanıcı Chrome veya Edge üzerinde incelemek istediği web sayfasını açar ve Scam Detector eklentisinden taramayı başlatır.
2. Eklenti açık sekmedeki HTTP/HTTPS bağlantılarını toplar, tekrarları ayıklar ve en fazla 2.500 bağlantıyı yerel ön kontrolden geçirir.
3. URL yapısındaki risk işaretleri ve alan adı çeşitliliği dikkate alınarak derin inceleme için en fazla 4 temsilî bağlantı seçilir.
4. Gizli oturum veya erişim parametresi, e-posta ya da telefon benzeri kişisel bilgi taşıma ihtimali bulunan URL'ler uzak tarayıcıya gönderilmez.
5. Seçilen bağlantılar Vercel API üzerinden Render'daki Playwright servisine iletilir. Playwright her bağlantıyı yeni ve çerezsiz bir tarayıcı bağlamında açar; yönlendirme, form, parola/OTP/ödeme alanı, marka uyumsuzluğu ve ilgili görünür metin gibi sinyalleri inceler.
6. Sınırlı teknik bulgular DeepSeek'e gönderilir. Değerlendirme sonuçları eklentiye döndürülür ve kullanıcıya gösterilir.

## Ekip katkıları

- Tahtadaki sunumu Mustafa yaptı.
- Siteyi ilk açan kişi Muhammed Enes.
- Geri kalan kodlamalar Hanifi ve Aslan tarafından birlikte yapıldı.

## Kurulum

1. Eklenti ZIP dosyasını bilgisayarınıza çıkarın.
2. Chrome için `chrome://extensions`, Microsoft Edge için `edge://extensions` sayfasını açın.
3. Geliştirici modunu etkinleştirin.
4. **Paketlenmemiş öğe yükle / Açılmışı yükle** seçeneğine tıklayın ve çıkarılan dosyalar içindeki `chrome-extension` klasörünü seçin.

## Önemli sınırlamalar ve gizlilik

- Bu sürüm sayfadaki her bağlantıyı uzaktan açmaz; en fazla 4 temsilî bağlantı derinlemesine incelenir. Binlerce bağlantının tamamını tek taramada açmak kaynak, süre ve kötüye kullanım açısından uygun değildir.
- Bağlantı sayısının büyük olması, tüm bağlantıların güvenli olduğu anlamına gelmez. Derin taranmayan bağlantılar yalnızca yerel ön analizden geçmiş olur.
- CAPTCHA, oturum gereksinimi, bot koruması, ağır JavaScript veya sunucu zaman aşımı nedeniyle bazı sayfalar incelenemeyebilir. İncelenemeyen bir bağlantı güvenli kabul edilmemeli; sonucu belirsiz olarak değerlendirilmelidir.
- Form değerleri, çerezler ve kullanıcının açık tarayıcı oturumu kopyalanmaz. Tarayıcı formları doldurmaz veya göndermez; dosya indirmelerini de kabul etmez.
- Bu araç antivirüs veya tam kapsamlı zararlı yazılım sandbox'ı değildir ve kesin güvenlik garantisi vermez.

## Sürüm

**v1.2.1**
