# v1.2.1 – Gerçek sayfa inceleme hattı ve kalite düzeltmeleri

## Yeni tarama akışı

- Açık sayfadaki bağlantıların tamamı tarayıcıda yerel URL ön kontrolünden geçer.
- Risk seviyesi yüksek bağlantılar önceliklendirilir; farklı kayıtlı alan adlarından en fazla dört bağlantı seçilir.
- Seçilen bağlantılar Vercel API üzerinden Render Playwright tarayıcısına gönderilir.
- Her URL ayrı tarayıcı context'inde, cookiesiz/geçici oturumla açılır.
- Sayfa yönlendirmeleri, form hedefleri, parola/OTP/ödeme alanları, aciliyet dili, harici iframe/script ve indirme denemeleri ölçülür.
- Sayfa içeriğinin tamamı değil, yalnızca ilgili görünür metinden en fazla beş kısa ve maskelenmiş kanıt parçası alınır.
- DeepSeek yapılandırılmış teknik bulguları değerlendirir; yerel veya teknik seviye riskini düşüremez.
- Playwright başarısız olduğunda servis kesilse bile DeepSeek yerel bulguları değerlendirebilir; bağlantı `review`/inceleme gerekli durumundan aşağı düşürülemez.

## Güvenlik ve gizlilik

- Render toplu tarama endpoint'i `SCANNER_SHARED_SECRET` ile korunur.
- Aynı gizli değer Vercel'de `RENDER_SCANNER_TOKEN` olarak saklanır; eklentiye taşınmaz.
- Eklenti kaynak kimliği `ALLOWED_EXTENSION_ORIGINS` allowlist'i ile denetlenir.
- URL sorgularında oturum/erişim anahtarı olabilecek parametreler uzak taramaya gönderilmez.
- Render her başlangıç URL'si ve alt isteği için DNS/IP denetimi yapar; özel/yerel/rezerve adreslere erişimi engellemeye çalışır.
- Form alanı değerleri okunmaz; form gönderimi, indirme ve popup kabul edilmez.
- Chromium site isolation ayarlarını devre dışı bırakan eski launch argümanları kaldırıldı.

## Yerel testler

- 19 URL analiz senaryosu başarılı.
- Aday seçiminde risk önceliği, alan adı çeşitliliği ve hassas parametreli URL'leri göndermeme testi başarılı.
- Mock API entegrasyon testinde CORS izin kontrolü, Vercel → Render gizli token gönderimi ve DeepSeek sonuç eşleştirmesi başarılı.

Bu testler gerçek internet hedeflerinde Playwright taramasının veya canlı API anahtarlarının çalıştığını kanıtlamaz. Canlı doğrulama deploy sonrasında yapılmalıdır.


## v1.2.1 kalite ve gizlilik düzeltmeleri
- Kişisel bilgi/oturum parametresi ve e-posta/telefon benzeri sorgu değerleri uzak taramadan çıkarılır.
- Tarayıcıda resim istekleri engellenerek kaynak tüketimi azaltılır; WebRTC API yüzeyi en iyi gayretle kapatılır.
- HTTPS→HTTP protokol düşüşü ek inceleme sinyali olarak raporlanır.
- Popup, yerel ön kontrol ile uzaktan derin tarama kapsamı arasındaki farkı açıkça gösterir; Playwright sayısı ve DeepSeek sonucu ayrı raporlanır.
- Uzak tarayıcıya giden metinlerde e-posta/telefon benzeri değerler maskelenir; kişisel bilgi taşıma ihtimali olan URL sorgu değerleri uzak taramadan çıkarılır.
- DeepSeek API model kimliği güncel desteklenen `deepseek-flash` olarak değiştirildi; eski `deepseek-chat` adı DeepSeek tarafından kullanımdan kaldırıldı.
- Playwright ulaşılamadığında analiz sessizce kaybolmaz: DeepSeek URL sinyallerini değerlendirebilir, fakat sonuç en az `review` kalır.
