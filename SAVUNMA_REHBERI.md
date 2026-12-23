# FL-IDS Güvenlik Projesi — Baştan Sona Port 8080 Canlı Savunma & Wireshark Rehberi

Bu rehber, proje savunmasında **`C:\Users\murat\Desktop\federe`** klasöründe **en baştan en sona kadar tüm deneyleri (Veri/Sertifika → E1 → E2 → Güvenlik Testleri → E3 → E4 → E5 → E6)** sırasıyla **`Port 8080`** üzerinden nasıl çalıştıracağınızı, terminalde ne göreceğinizi, **Wireshark'ta ağ üzerinden ne göstereceğinizi** ve **hocaya ne söyleyeceğinizi** adım adım anlatır.

---

## 0. Hızlı Kısayol Kullanımı (`deneyler.ps1` — Tek Kelimeyle Çalıştırma!)

Uzun komutları tek tek yazmak yerine PowerShell'de klasöre girip kısayol dosyasını **bir kez** yüklemeniz yeterlidir:
```powershell
cd C:\Users\murat\Desktop\federe
. .\deneyler.ps1
```
*(Başındaki **nokta + boşluk** `. .\deneyler.ps1` kısayolları terminale tanımlar. Hoca tur sayısını, portu veya zehirleme oranını değiştirmenizi isterse `deneyler.ps1` dosyasının en üstündeki `$VARSAYILAN_TUR`, `$VARSAYILAN_ZEHIR_ORANI` vb. değişkenleri düzenleyip tekrar `. .\deneyler.ps1` yazmanız veya `deney_E5 -PoisonRate 0.6 -Rounds 5` şeklinde parametre vermeniz yeterlidir!)*

| Yazacağınız Kısa Komut | Yaptığı İş |
|---|---|
| `wireshark_canli` | Wireshark'ı `Port 8080` canlı dinlemede ve filtreli başlatır |
| `pcap_E2` / `pcap_E3` | Hazır E2 (şifresiz) veya E3 (`TLSv1.3`) `.pcapng` dosyasını çözümlenmiş açar |
| `deney_hazirlik` | Veri SHA-256 doğrulama + Sertifika/Anahtar üretimi |
| `deney_E1` | E1 Merkezi Eğitim |
| `deney_E2` | E2 Şifresiz Federe Öğrenme (`Port 8080`) |
| `deney_E3` | E3 TLS 1.3 + ECDSA Auth Federe Öğrenme (`Port 8080`) |
| `deney_guvenlik` | Zorunlu 3 Güvenlik Testi (Otomatik) |
| `saldiri_sunucu_sahte` / `saldiri_istemci_test` | `Port 8080`'de sahte sertifikalı sunucu kurma ve reddedilme testi |
| `saldiri_sunucu_gercek` / `saldiri_kayitsiz_c5` / `saldiri_yanlis_anahtar` | `Port 8080`'de kayıtsız 5. istemci ve yanlış özel anahtar reddi testi |
| `deney_E4` | E4 Non-IID Dengesiz Veri Dağılımı (`Port 8080`) |
| `deney_E5` | E5 Etiket Zehirleme Saldırısı - FedAvg (`Port 8080`) |
| `deney_E6` | E6 Coordinate-wise Median Savunması (`Port 8080`) |

---

## 0.1. Savunma Başlamadan Hemen Önce (Manuel Uzun Komut Karşılıkları)

1. **PowerShell** açın ve proje klasörüne girin:
   ```powershell
   cd C:\Users\murat\Desktop\federe
   ```
2. **Wireshark**'ı Loopback (`127.0.0.1`) ağ kartını canlı dinleyecek ve `8080` (artı güvenlik testi portları `8081–8083`) üzerindeki dolu paketleri gösterecek şekilde tek komutla başlatın:
   ```powershell
   Start-Process "C:\Program Files\Wireshark\Wireshark.exe" -ArgumentList '-i', '\Device\NPF_Loopback', '-k', '-d', 'tcp.port==8080,http2', '-Y', 'tcp.port == 8080 && tcp.len > 0'
   ```
   *(Bu komut Wireshark'ı açar, `Adapter for loopback traffic capture` üzerinde canlı yakalamayı başlatır, `8080` portunu HTTP/2-gRPC olarak çözümler ve boş TCP ACK paketlerini gizler.)*

> **Wireshark `Port 8080` Altın Kuralı (`HTTP2` ↔ `TLS` Geçişi):**
> Wireshark aynı portu (`8080`) aynı anda hem şifresiz `HTTP2` hem şifreli `TLS` olarak çözemez:
> - **E2 (Şifresiz)** çalışırken yukarıdaki komut sayesinde otomatik **`HTTP2 / GRPC`** görünür.
> - **E3 (TLS 1.3)** deneyine geçtiğiniz anda Wireshark'ta herhangi bir `8080` paketine **Sağ Tık → `Decode As...`** yapıp sağdaki **`Current`** sütununu `HTTP2` yerine **`TLS`** seçip **OK**'a basın! O andan itibaren E3, E4, E5 ve E6'nın tamamı otomatik olarak **`TLSv1.3`** olarak çözümlenir.
> - *(İpucu: Her yeni deneye geçmeden önce Wireshark'ın sol üstündeki **yeşil köpekbalığı yüzgeci (Restart current capture) → Continue without Saving** butonuna basarsanız ekran tertemiz olur ve sadece o anki deneyin paketleri akar!)*

---

## ADIM 1: Veri Doğrulama ve Kriptografik Sertifika/Anahtar Üretimi

### 1. Ne Yazacağız? (PowerShell)
```powershell
# 1) Veri setinin SHA-256 doğrulaması, train-only Z-skor ölçekleme ve IID/Non-IID bölünmesi
.\venv\Scripts\python.exe src/data_prep.py

# 2) Yerel Kök CA, Sunucu TLS sertifikası (SAN=localhost,127.0.0.1) ve 5 ECDSA P-384 anahtarı üretimi
.\venv\Scripts\python.exe scripts/generate_certs.py
```

### 2. Terminalde ve Klasörde Ne Göstereceğiz?
- `Official dataset package detected: SHA-256 verified OK.` → *"50.000 kayıtlık CICIoT2023 ortak verisinin bütünlüğünü doğruladık."*
- **IID Split Tablosu:** 4 istemcinin her birine `5.000 Normal + 5.000 Saldırı = 10.000` kayıt düştüğünü gösterin.
- **Non-IID Split Tablosu:** 4 istemciye `%20, %40, %60, %80 Normal` oranlarıyla dengesiz veri düştüğünü gösterin.
- `config/scaler_params.json` → *"Veri sızıntısını (data leakage) önlemek için ortalama ve standart sapma yalnızca 40.000 eğitim verisinden hesaplandı; 5.000 `val` ve 5.000 `test` verisi sadece sunucuda tutulur."*
- `certs_and_keys/` klasörü → `ca.crt` (Kök CA), `server.crt` (Sunucu TLS sertifikası), `client1..4.key/.pub` (4 yetkili istemci), `client5_unregistered.key` (saldırı testi için kayıtsız 5. istemci) ve `authorized_keys.txt` (izinli açık anahtar listesi).
- *(Bu adımda ağ trafiği yoktur; her şey yerel hazırlıktır.)*

---

## ADIM 2: Deney E1 — Merkezi Eğitim (Referans Başarı Çizgisi)

### 1. Ne Yazacağız? (PowerShell)
```powershell
.\venv\Scripts\python.exe src/centralized_train.py
```

### 2. Terminalde ve Çıktılarda Ne Göstereceğiz?
- **Ne Yapar?** Federe öğrenme olmadan 40.000 eğitim verisinin tamamını tek bir PyTorch MLP (`39 → 64 → 32 → 1`) modelinde 10 epoch eğitir (~5 saniye).
- **Terminal Çıktısı:**
  - `Accuracy            : 0.990600` (`%99,06`)
  - `Attack Recall (TPR) : 0.982000` (`%98,20`)
  - `F1-score            : 0.990518`
  - `FPR                 : 0.000800` (`%0,08` yanlış alarm)
  - `Confusion Matrix    : TN=2498, FP=2, FN=45, TP=2455`
- **Açılacak Çıktı Dosyaları:** `results/e1_confusion_matrix.png` ve `results/e1_loss_curve.png`.
- **Wireshark:** E1 tek süreçte yerel çalıştığı için `8080` portunda ağ paketi oluşmaz.
- **Hocaya Cümleniz:** *"Hocam tüm verileri tek merkeze toplasaydık alacağımız referans başarı `%99,06` olacaktı. Şimdi verileri hiç toplamadan gerçek ağ üzerinden Federe Öğrenmeye geçiyoruz."*

---

## ADIM 3: Deney E2 — Şifresiz Federe Öğrenme (`Port 8080`, IID, FedAvg)

### 1. Wireshark Hazırlığı
- Wireshark'ta filtre çubuğunda `tcp.port == 8080 && tcp.len > 0` yazılı olduğundan emin olun (sol üstten yeşil yüzgeç ile ekranı temizleyebilirsiniz).

### 2. Ne Yazacağız? (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode iid -Strategy fedavg -OutputPrefix e2_iid_unencrypted
```
*(Dikkat: `-Tls` parametresi YOK — iletişim tamamen şifresiz!)*

### 3. Terminalde Ne Göstereceğiz?
- `Started Server PID=...` ve `Started Client 1..4 PID=...` → *"Simülasyon değil; 1 sunucu ve 4 istemci işletim sisteminde 5 ayrı süreç olarak `127.0.0.1:8080` üzerinden konuşuyor."*
- 10. tur sonunda `Accuracy: 0.9904`, `Attack Recall: 0.9816`, `F1: 0.9903` → *"Merkezi E1 başarısına ulaştık AMA ağ tarafında büyük bir güvenlik açığı var!"*

### 4. Wireshark'ta Hocaya Ne Göstereceğiz? (Şifresiz Ağ Kanıtı)
Canlı yakalanan `8080` paketleri arasında şu **2 paketi** tıklayıp gösterin:
1. **`HTTP2` → `HEADERS[1]: POST /flwr.proto.FlowerService/Join` paketi:**
   - Orta panelde `HyperText Transfer Protocol 2` sekmesini açın: `:path: /flwr.proto.FlowerService/Join` ve `content-type: application/grpc` satırlarının **apaçık okunduğunu** gösterin.
2. **`GRPC/PB` → `DATA[1] (GRPC) (PROTOBUF)` (~19.740 baytlık büyük paket — EN VURUCU KANIT!):**
   - Bu pakete tıklayın ve en alttaki **ASCII (sağ alt metin)** kutusuna bakın (veya **Sağ Tık → `Follow` → `TCP Stream`** seçin).
   - Sağ tarafta düz metin olarak şu satırı parmağınızla gösterin:
     ```text
     NUMPY..v.{'descr': '<f4', 'fortran_order': False, 'shape': (64, 39), }
     ```
   - **Hocaya Cümleniz:** *"Hocam bakın, şifreleme olmadığı için ağdaki bir dinleyici şu an bizim sinir ağımızın ilk katman ağırlık matrisini (`shape: (64, 39)`, `float32`) ve gönderilen tüm 4.673 ağırlık parametresini kablo üzerinden canlı olarak çalabiliyor ve değiştirebiliyor!"*

---

## ADIM 4: Deney E3 — TLS 1.3 + ECDSA Kimlik Doğrulamalı Federe Öğrenme (`Port 8080`, IID, FedAvg)

### 1. Wireshark'ta `TLS` Moduna Geçiş (Çok Önemli 2 Tık!)
1. Wireshark'ta sol üstteki **yeşil yüzgeç (`Restart current capture`) → `Continue without Saving`** tıklayarak eski şifresiz paketleri temizleyin.
2. Komutu çalıştırdığınızda ilk paket düşer düşmez herhangi bir `8080` paketine **Sağ Tık → `Decode As...`** yapın → sağdaki **`Current`** sütununda `HTTP2` yazan yeri **`TLS`** yapıp **OK**'a basın! *(Bundan sonraki tüm deneylerde `TLSv1.3` otomatik görünecek.)*

### 2. Ne Yazacağız? (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode iid -Strategy fedavg -Tls -OutputPrefix e3_iid_tls_fedavg_seed42
```

### 3. Terminalde Ne Göstereceğiz?
- `Secure gRPC TLS 1.2/1.3 + ECDSA Client Auth listening on 127.0.0.1:8080`
- 4 adet `[ServerAuth] ALLOW peer=ipv4:127.0.0.1:... tls=ssl authorized_client=client1..4 fp=SHA256:...` → *"Her istemci zaman damgası, tek kullanımlık `nonce` ve ECDSA P-384 dijital imzasıyla doğrulandı."*
- 10. tur sonunda `Accuracy: 0.9904`, `Attack Recall: 0.9816`, süre `~10.3 sn` → *"TLS 1.3 ve ECDSA kimlik doğrulama model başarımından hiçbir şey kaybettirmedi!"*

### 4. Wireshark'ta Hocaya Ne Göstereceğiz? (TLS 1.3 Ağ Kanıtı)
1. **`Client Hello` ve `TLSv1.3 Server Hello` paketleri:**
   - `Server Hello` paketine tıklayıp orta panelden `Transport Layer Security → TLSv1.3 Record Layer → Handshake Protocol: Server Hello → Cipher Suite` satırını açın:
   - **`Cipher Suite: TLS_CHACHA20_POLY1305_SHA256 (0x1303)`** satırını gösterin!
2. **`TLSv1.3 Application Data` paketleri:**
   - El sıkışmadan sonraki tüm paketlerin **`Application Data`** olarak şifrelendiğini gösterin.
3. **Sağ Tık → `Follow` → `TCP Stream`:**
   - Az önce E2'de `FlowerService/Join` ve `NUMPY shape: (64, 39)` yazan yerin artık **tamamen okunamaz şifreli baytlara** dönüştüğünü; ECDSA kimlik imzalarının (`x-flwr-signature`) bile TLS tünelinin içinde gizlendiğini gösterin!

---

## ADIM 5: Kriptografik Saldırı ve Reddetme Testleri (`Port 8080` Üzerinde Canlı Ağ Kanıtı!)

Hoca *"Peki sahte bir sunucu kurarsak veya kayıtsız 5. bir bilgisayar `8080` portuna sızmaya çalışırsa ağda ne oluyor, canlı gösterin"* derse, hem otomatik test betiğimizi hem de doğrudan `8080` portunda canlı saldırıyı gösterebilirsiniz!

### Yöntem A: `Port 8080` Üzerinde Canlı Saldırı Simülasyonu (2 Ayrı PowerShell Sekmesiyle — En Etkileyici Şov!)

1. **Test 1 — Sahte Sertifikalı (MITM) Sunucunun Ağda Reddi (`Port 8080`):**
   - Wireshark'ı yeşil yüzgeçle temizleyin (`tcp.port == 8080 && tcp.len > 0`).
   - **1. PowerShell'de** sahte (`untrusted_server.crt`) sertifikalı sunucuyu `8080`'de açın:
     ```powershell
     .\venv\Scripts\python.exe src/fl_server.py --host 127.0.0.1 --port 8080 --rounds 1 --num-clients 1 --tls --ca-cert certs_and_keys/untrusted_ca.crt --server-cert certs_and_keys/untrusted_server.crt --server-key certs_and_keys/untrusted_server.key
     ```
   - **2. PowerShell'de** gerçek Kök CA'ya (`ca.crt`) güvenen İstemci 1'i `8080`'e bağlayın:
     ```powershell
     .\venv\Scripts\python.exe src/fl_client.py --client-id 1 --server-address 127.0.0.1:8080 --tls --max-retries 0
     ```
   - **Ne Görünür?**
     - **Terminalde:** `CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate` hatasıyla istemci bağlantıyı anında reddeder! *(Ardından 1. PowerShell'de `Ctrl+C` ile sahte sunucuyu kapatın.)*
     - **Wireshark'ta (`8080`):** `Client Hello` → sahte `Server Hello` → ve hemen arkasından istemcinin sunucuya fırlattığı **`TLSv1.3 Alert`** paketi! Hiçbir uygulama verisi gönderilmeden bağlantı el sıkışmada kesilir!

2. **Test 2 — Kayıtsız 5. İstemcinin ve Yanlış Özel Anahtarın `Port 8080`'de Reddi:**
   - Wireshark'ı yeşil yüzgeçle temizleyin.
   - **1. PowerShell'de** gerçek, güvenli sunucuyu `8080`'de açın:
     ```powershell
     .\venv\Scripts\python.exe src/fl_server.py --host 127.0.0.1 --port 8080 --rounds 1 --num-clients 4 --tls
     ```
   - **2. PowerShell'de** önce **kayıtsız 5. istemciyle** sızmayı deneyin:
     ```powershell
     .\venv\Scripts\python.exe src/fl_client.py --client-id 5 --server-address 127.0.0.1:8080 --tls --client-key certs_and_keys/client5_unregistered.key --max-retries 0
     ```
   - Ardından **İstemci 1'in açık anahtarını taklit edip yanlış gizli anahtarla imza atmayı** deneyin:
     ```powershell
     .\venv\Scripts\python.exe src/fl_client.py --client-id 1 --server-address 127.0.0.1:8080 --tls --client-key certs_and_keys/client5_unregistered.key --client-pub certs_and_keys/client1.pub --max-retries 0
     ```
   - **Ne Görünür?**
     - **Sunucu Terminalinde:** `[ServerAuth] DENY ... reason=unregistered_or_revoked_key` ve `[ServerAuth] DENY ... reason=invalid_ecdsa_signature`!
     - **İstemci Terminalinde:** `StatusCode.UNAUTHENTICATED`!
     - **Wireshark'ta (`8080`):** TLS el sıkışması tamamlanır (sunucu gerçek olduğu için), saldırgan sadece **küçük (~150-500 baytlık) ilk kimlik paketini** gönderir, sunucu anında reddedip bağlantıyı kapatır — **hiçbir ~19 KB'lık model ağırlık paketi ağdan geçmez!** *(1. PowerShell'de `Ctrl+C` ile sunucuyu kapatın.)*

### Yöntem B: Tüm Güvenlik Testlerini Otomatik Çalıştırma (Canlı İptal / Revocation Dahil)
Canlı anahtar iptali (`client4`'ün `authorized_keys.txt` içinden silinmesi) dahil tüm pozitif/negatif testleri tek seferde koşturmak için:
```powershell
.\venv\Scripts\python.exe scripts/run_security_tests.py
```
*(Wireshark'ta görmek isterseniz filtreye `tcp.port in {8081, 8082, 8083} && tcp.len > 0` yazmanız yeterlidir; `8081`, `8082`, `8083` portlarını Wireshark otomatik `TLSv1.3` olarak çözer.)*

---

## ADIM 6: Deney E4 — Non-IID (Dengesiz Veri Dağılımı, `Port 8080`, TLS 1.3 + Auth)

### 1. Ne Yazacağız? (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode non-iid -Strategy fedavg -Tls -OutputPrefix e4_non_iid_tls_fedavg_seed42
```

### 2. Terminalde, Grafikte ve Wireshark'ta Ne Göstereceğiz?
- **Terminalde:** İstemciler `%20, %40, %60, %80 Normal` oranlı dengesiz verilerle eğitildiği için 1. turda doğruluk daha düşük ve FPR daha yüksek başlar (*Client Drift*), ancak 10. tur sonunda `Accuracy: 0.9900` civarına toparlanır.
- **Wireshark'ta (`tcp.port == 8080 && tcp.len > 0`):** 4 istemcinin 10 tur boyunca `127.0.0.1:8080` üzerinden tamamen `TLSv1.3 Application Data` paketleriyle şifreli ağırlık alışverişi yaptığını gösterin.
- **Açılacak Grafik:** `results/learning_curves_e3_e4.png` → İlk 4 turda kırmızı Non-IID eğrisinin mavi IID eğrisinin altında kaldığını, turlar ilerledikçe yakınsadığını gösterin.

---

## ADIM 7: Deney E5 — İçeriden %100 Etiket Zehirleme Saldırısı (`Port 8080`, FedAvg - Savunmasız)

### 1. Ne Yazacağız? (PowerShell)
```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode iid -Strategy fedavg -PoisonRate 1.0 -Tls `
  -OutputPrefix e5_iid_poison100_fedavg_seed42
```

### 2. Wireshark'ta ve Terminalde Ne Göstereceğiz? (Çok Önemli Yorum!)
- **Wireshark'ta (`8080`):** İstemci 1'in paketleri de diğer 3 dürüst istemci gibi **geçerli `TLSv1.3 Application Data`** olarak görünür!
  - **Hocaya Cümleniz:** *"Hocam Wireshark'a baktığımızda İstemci 1'in trafiği tamamen geçerli TLS 1.3 şifreli ve ECDSA imzalıdır; çünkü İstemci 1 geçerli anahtara sahip yetkili bir iç tehdit (insider threat)! Ağ şifrelemesi içerideki verinin zehirlenmesini yakalayamaz."*
- **Terminalde:**
  - `Started Client 1 ... (poison_rate=1)`
  - `[ServerAuth] ALLOW ... authorized_client=client1` (Kimliği geçerli olduğu için kapıdan geçti!)
  - `Round 01/10 | ... test_loss=0.156657 ... recall=0.9660` → **Temiz E3'te `0.064` olan Test Loss 1. turda `0.1566`'ya (+%144) fırladı!**
  - 10. tur sonunda bile `Test Loss: 0.051378` yüksek kaldı ve `Attack Recall: 0.9808` (`FN=48`, kaçırılan saldırı arttı).

---

## ADIM 8: Deney E6 — Coordinate-wise Median Savunması (`Port 8080`, %100 Saldırı Altında Savunma!)

### 1. Ne Yazacağız? (PowerShell)
Üstteki E5 komutunun birebir aynısı; yalnızca `-Strategy fedavg` yerine **`-Strategy median`** yazıyoruz:
```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode iid -Strategy median -PoisonRate 1.0 -Tls `
  -OutputPrefix e6_iid_poison100_median_seed42
```

### 2. Terminalde, Wireshark'ta ve Grafiklerde Ne Göstereceğiz? (Büyük Final!)
- **Wireshark'ta (`8080`):** Yine 4 istemcinin tamamı TLS 1.3 üzerinden ~19 KB'lık şifreli ağırlık güncellemelerini `8080` portuna gönderir.
- **Terminalde (Parmağınızla Göstereceğiniz Satır!):**
  ```text
  [Defense:Median] Round 01 | aggregated 4 clients | L2_dist_to_median=(c3:0.4397, c1:3.4854, c4:0.4879, c2:0.4260)
  ```
  - **Hocaya Cümleniz:** *"Hocam sunucu şifreli ağırlıkları açtıktan sonra `Coordinate-wise Median` çalıştırdı. Bakın dürüst istemcilerin (`c2, c3, c4`) medyan modele L2 uzaklığı `0.42 - 0.48` iken, zehirli `c1`'in uzaklığı **`3.48`** (~8 kat uzakta)! Medyan her parametrede ortadaki iki değeri seçtiği için `c1`'in uç ağırlıklarını otomatik olarak çöpe attı!"*
  - `Round 01/10` `test_loss` anında `0.1566`'dan **`0.0650`'ye** indi!
  - 10. tur sonunda `Test Loss: 0.042289`, `Accuracy: 0.990600`, `Attack Recall: 0.981600` (`FN=46`) ile **temiz E3 başarımı %100 geri kazanıldı!**

---

## ADIM 9: Kapanış — 3 Tohumlu (`seeds=42, 43, 44`) Genel Tablo ve Grafikleri Gösterme

Canlı demolar bittikten sonra `C:\Users\murat\Desktop\federe` içindeki şu dosyaları açarak tüm 24 koşunun istatistiksel (`Ortalama ± Standart Sapma`) sonuçlarını gösterin:

1. **Akademik Rapor (Tarayıcıda Tam Görünüm):** `report/report.html`
2. **Özet Metrik Tablosu:** `results/summary_metrics.csv`
3. **Saldırı vs. Savunma Tur Eğrileri (%30, %60, %100):** `results/learning_curves_e5_e6.png`
4. **Saldırı vs. Savunma Sütun Karşılaştırması:** `results/attack_defense_comparison.png`
5. **E1–E6 Genel Karşılaştırma Grafiği:** `results/overall_experiments_comparison.png`
6. **Teslim Paketi Hijyen Kontrolü (Özel Anahtar ve Veri Sızmadığının Kanıtı):**
   ```powershell
   .\venv\Scripts\python.exe scripts/check_submission.py
   ```
