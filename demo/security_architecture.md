# MiniSOC güvenlik mimarisi

| Sınır | Güvenlik kararı | Kalan risk |
| --- | --- | --- |
| SSH host → log dosyası | Program SSH hostuna bağlanmaz. Daha önce toplanan kayıtları yerel dosyadan okur ve alanları doğrular. | Log silinmiş, manipüle edilmiş veya eksikse tespit de etkilenir. Bu sürüm kaynağın bütünlüğünü doğrulamaz. |
| Dosya → CLI | IP, port, zaman ve olay türü doğrulanır. Desteklenmeyen kayıtlar sayılır. YAML güvenli ayrıştırıcıdan geçer ve yürütülebilir alanları allowlist ile sınırlandırılır. | Büyük dosyalar bellek tüketebilir. Dosya erişim izinleri çalıştıran kullanıcıya bağlıdır. |
| CLI → SQLite | SQL parametreleriyle uyarılar yazılır. Tekrar işleme aynı birincil anahtarlı kaydı günceller. | Veritabanında kullanıcı adları ve IP’ler bulunur. Dosya izinleri ve saklama süresi yerel operatörün sorumluluğundadır. |
| CLI → HTML → tarayıcı | Logdan gelen metinler HTML’e kaçışlanarak yazılır. Panel yerel dosyadır ve dış API isteği yapmaz. | HTML dosyası paylaşıldığında içerisindeki uyarı verisi de paylaşılır. |
| Deney → ücretsiz LLM | Modele senaryo metni ve şema gönderilir. Yerel veya gerçek loglar, parolalar ve test etiketleri gönderilmez. | Model geçersiz YAML üretebilir. Değerlendirici yalnızca izin verilen sayısal ayarları çalıştırır. |

Demo akışı yerel bir CLI, SQLite ve çevrimdışı HTML’den oluşur. REST endpoint’i veya sürekli çalışan bir sunucu bulunmaz. Bu tasarım uzak erişim ve sunucu kimlik doğrulaması yüzeylerini kapsam dışında bırakır.
