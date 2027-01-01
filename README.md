## Nasıl Kurulur?

Chromium tabanlı tarayıcılar (Chrome, Edge, Brave vb.) için geliştirilmiş basit ve çevrimdışı çalışan bir şifre oluşturucu eklentisidir. Hiçbir veriyi dışarı göndermez ve rastgele şifre üretmek için tarayıcının yerleşik Web Crypto API (`crypto.getRandomValues`) özelliğini kullanır.

1. Bu depoyu indirin veya klonlayın ve tüm dosyaları (`manifest.json`, `popup.html`, `popup.css`, `popup.js` ve varsa `icon.png`) tek bir klasörün içine koyun.
2. Tarayıcınızın uzantılar sayfasını açın (`chrome://extensions`, `edge://extensions` veya `brave://extensions`).
3. Sağ üst köşeden **Geliştirici modu** (Developer mode) seçeneğini açın.
4. **Paketlenmemiş öğe yükle** (Load unpacked) butonuna tıklayın ve dosyaların bulunduğu klasörü seçin.
5. Araç çubuğundaki uzantılar (yapboz) simgesine tıklayıp **Akıllı Şifre Oluşturucu** eklentisini sabitleyerek kolayca kullanmaya başlayın.
