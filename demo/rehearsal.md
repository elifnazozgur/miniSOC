# MiniSOC final sunum provası

## 5 dakikalık akış

1. **0:00–0:40** Bir SSH dizisi birden fazla uyarı üretebilir. MiniSOC bu uyarıları ilişkilendirip hangi olayı önce inceleyeceğimizi açıklar.
2. **0:40–1:30** Girdi olarak OpenSSH, CSV veya JSON okunur. Normalleştirilmiş kayıtları beş kural inceler. Ham uyarılar JSON ve isteğe bağlı SQLite çıktısında tutulur.
3. **1:30–3:00** README'deki PowerShell komutuyla örneği çalıştır. İlk kartta R1, R2 ve R4 sırasını göster. 58,5 puanın dört katkısını söyle. Ardından ortak IP örneğinin 7,5 puanına tıkla veya düşük önem filtresini göster.
4. **3:00–4:20** 70 senaryoda mevcut üç kural 42 uyarı üretti. Korelasyon bunları 35 karta indirdi ve tespit sonuçları aynı kaldı. Puan eşiğinden 7 kart geçti. Yanlış pozitifler 7’den 0’a inerken bulunan gerçek pozitifler 28’den 7’ye düştü. Yeni R3 yedi ek sinyal üretti. Bu senaryoları R2 zaten yakalıyordu.
5. **4:20–5:00** Loghub biçim kapsamını ve uyarı hacmini gösterdi. Ürünün çıktısı düşük skorlu kartları da incelemeye açık tutar.

## Hoca soruları

**R1 ve R2 arasındaki fark ne?** R1 bir kullanıcıdaki başarısız denemeleri sayar. R2 aynı host ve kaynak IP için kaç farklı hesapta başarısız giriş olduğunu sayar.

**R4 ile olay korelasyonu arasındaki fark ne?** R4, aynı host, IP ve kullanıcıyla R1’den sonra gelen başarıyı ayrı bir sinyal olarak çıkarır. Olay korelasyonu ise farklı kural çıktılarının ve katkılarının aynı inceleme kartında görünmesini sağlar.

**R5 her yeni kullanıcının ilk girişini uyarı yapıyor mu?** Hayır. İlk başarılı kaynak geçmişi başlatır. Aynı host ve hesabın sonraki yeni kaynakları uyarı üretir. VPN ve IP değişiklikleri de bu sinyali oluşturabilir.

**Neden 58,5?** 15 başarısız deneme 7,5 puan, altı hesap 6 puan, başarısız denemelerden sonra başarılı giriş 30 puan, admin hesap adı 15 puan. Bu değer sıralama için kullanılan ağırlıklı bir toplam.

**Hipotez gerçekleşti mi?** Kısmen. Kart sayısı düştü. 40 puan eşiğinde yanlış pozitif azalırken recall %80’den %20’ye indi. Bu nedenle düşük skorlu kartları koruyup önceliklendirme için puanı kullanıyoruz.

**0 yanlış pozitif sonucunu genelleyebilir misin?** Bu sayı 35 negatif sentetik test senaryosu için geçerli. Loghub örneğinde doğrulanmış etiket olmadığından oradaki sonuç uyarı hacmiyle sınırlı.

**Credential stuffing nerede?** Proposal’daki bu kural parola çiftlerini gözlemlemeyi gerektiriyordu. OpenSSH kayıtlarında denenmiş parola bulunmadığından R3’ü açıkça geçersiz olarak işaretlenen farklı kullanıcı adlarının kısa sürede denenmesine göre değiştirdik.

**Neden aynı IP olayları birleştiriyorsun?** Aynı host, aynı kaynak IP ve ilk uyarıdan itibaren 60 dakikalık pencere kullanıyorum. Ortak ağ çıkışlarında farklı kişilerin eylemleri aynı kartta birleşebileceği için zaman çizelgesi ve hesap bilgileri incelenebilir kalıyor.

**SQLite’a neden yazıyorsun?** Ham uyarıları tekrar inceleyebilmek için. Aynı dosyayı yeniden işleyince kural, zaman, host, IP ve kullanıcı anahtarı eşleşen satır güncelleniyor.
