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

## Android SMS Güvenlik Uygulaması (APK)

Proje bünyesine gelen SMS'leri arka planda analiz eden bir Android uygulaması (`android/` dizini) ve GitHub Actions üzerinden otomatik APK derleme iş akışı (`.github/workflows/build-apk.yml`) eklenmiştir.

### Nasıl çalışır?

1. Uygulama, telefona gelen standart SMS mesajlarını arka planda yakalar (`BroadcastReceiver` ve `WorkManager`).
2. Gizlilik amacıyla, içinde bağlantı bulunmayan tek kullanımlık doğrulama kodları (OTP) sunucuya gönderilmeden yerel olarak atlanır.
3. Mesaj içinde bağlantı varsa önce Render üzerindeki Playwright servisinde incelenir.
4. Mesaj metni ve varsa bağlantı tarama bulguları Vercel API üzerinden DeepSeek'e iletilir.
5. Değerlendirme sonucu (**GÜVENLİ**, **ŞÜPHELİ / RİSKLİ** veya **YÜKSEK RİSK**) bildirim olarak gösterilir ve uygulama içi geçmiş listesine kaydedilir.
6. Uygulama arayüzünde hızlı manuel test alanı ve canlı Vercel API adresini düzenleme seçeneği bulunur.

### APK derleme ve kurulum

1. `android/` dizininde veya iş akışı dosyasında değişiklik yapıldığında GitHub Actions (**Build Android APK**) otomatik olarak debug APK dosyasını derler.
2. GitHub deposundaki **Actions** sekmesinden son başarılı derlemeye girilerek **Artifacts** altındaki `dijital-kalkan-sms-apk` arşivi indirilir ve içindeki `app-debug.apk` telefona kurulur.
3. Android 13 ve üzeri cihazlarda SMS iznini etkinleştirmek için **Uygulama Bilgisi** ekranından **Kısıtlı ayarlara izin ver** seçeneği açılır; ardından **SMS** ve **Bildirim** izinleri verilir.
4. Arka planda kesintisiz çalışması için uygulama ayarlarından pil kısıtlamasının kaldırılması ve varsa **Otomatik başlatma** izninin açılması önerilir.

### Android uygulaması sınırlamaları

- Uygulama standart operatör SMS'lerini yakalar; internet üzerinden iletilen RCS sohbet mesajlarını kapsamaz.
- Render servisi uyku modundayken bağlantı içeren ilk analizin tamamlanması daha uzun sürebilir.

## Güvenlik ve Virüs Tarama Raporu

Kullanıcı güvenini sağlamak amacıyla derlenen Android uygulaması (`app-debug.apk`), 67 farklı lisanslı antivirüs ve güvenlik motorunun yer aldığı **VirusTotal** üzerinde taranmıştır.

- **Dosya Adı:** `app-debug.apk`
- **Dosya Boyutu:** 2.16 MB
- **Tarama Tarihi:** 31 Aralık 2026
- **Tarama Sonucu:** **0 / 67** (Hiçbir güvenlik motoru zararlı yazılım tespit etmedi)
- **SHA-256 Özeti:** `77d9f84cbbdb9d7db1a9b0850ab642a68f914a89e58314a48179f1a4b3583b0c`
- **Doğrulanabilir Rapor:** [VirusTotal Tarama Raporunu Görüntüle](https://www.virustotal.com/gui/file/77d9f84cbbdb9d7db1a9b0850ab642a68f914a89e58314a48179f1a4b3583b0c)

*Not: İndirilen APK dosyasının taratılan dosyayla birebir aynı olduğu yukarıdaki SHA-256 özeti üzerinden doğrulanabilir. Yeni bir derleme alındığında tarama raporu güncellenir.*

## Sürüm

**v1.2.1**
