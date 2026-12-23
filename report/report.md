# TLS 1.3 ve İstemci Kimlik Doğrulamalı Flower Federe Öğrenme Tabanlı Saldırı Tespit Sistemi (CICIoT2023)

**Bilgisayar Güvenliği Temelleri — Dönem Projesi Raporu**  
**Tarih:** Aralık 2026  
**Veri Seti:** CICIoT2023 Ortak Örneklemi (50.000 kayıt, 39 özellik, ikili sınıflandırma)  
**Çerçeve:** Flower `1.44.0` (gerçek gRPC soketleri), PyTorch `2.16.0+cpu`, Python `3.14.6`

---

## Özet

Bu çalışmada, IoT ağ trafiğindeki siber saldırıların ham veriyi merkezi bir sunucuya taşımadan tespit edilmesi amacıyla **Flower (`flwr==1.44.0`)** çerçevesi üzerinde **1 koordinatör sunucu ve 4 bağımsız işletim sistemi süreci olarak çalışan istemciden** oluşan bir Federe Öğrenme Tabanlı Saldırı Tespit Sistemi (FL-IDS) tasarlanmış, gerçeklenmiş ve güvenlik açısından kapsamlı biçimde değerlendirilmiştir. Sistem, **CICIoT2023** ortak veri paketi (`50.000` benzersiz kayıt; `40.000` eğitim, `5.000` doğrulama, `5.000` test) üzerinde 39 öznitelikli çok katmanlı algılayıcı (`MLP: 39 → 64 → 32 → 1`) modeli ile eğitilmiştir.

İletişim güvenliği, yerel bir Kök Sertifika Otoritesi (CA) altında üretilen `SAN=DNS:localhost,IP:127.0.0.1` sunucu sertifikasıyla zorunlu **TLS 1.3** (`TLS_CHACHA20_POLY1305_SHA256`) şifrelemesi ve Flower'ın kriptografik primitifleriyle uyumlu **ECDSA P-384 (`SECP384R1`)** asimetrik istemci kimlik doğrulaması (zaman damgası penceresi, tek kullanımlık `nonce` ve canlı iptal destekli `authorized_keys.txt`) katmanlarıyla sağlanmıştır. Ağ paket yakalamaları (`e2_unencrypted.pcapng` vs `e3_tls_encrypted.pcapng`) ve pozitif/negatif kimlik doğrulama logları (`tls_invalid_cert.log`, `auth_4_positive.log`, `auth_3_negative.log`) iletişim ve erişim kontrollerinin sahada çalıştığını doğrulamıştır.

Deneysel değerlendirmede (E1–E6; E3–E6 ve temiz savunma `E6-0%` dahil `seeds=[42, 43, 44]` üzerinde toplam 27 TLS+Auth koşusu):
- Merkezi taban çizgisi **E1** `%99,06` Accuracy, `%98,20` Attack Recall, `%99,05` F1 ve `%0,08` FPR elde etmiştir (`4,62 s`).
- Şifresiz (**E2**) ve TLS 1.3 + İstemci Auth korumalı IID federe eğitim (**E3**, `F1 = 0.9902 ± 0.0002`, `Attack Recall = 0.9816 ± 0.0000`) merkezi modele neredeyse birebir ulaşmış, TLS/kimlik doğrulama yalnızca `+%1,5` (`~24 KB`) ağ yükü ekleyip doğruluk kaybı yaratmamıştır.
- Non-IID dağılım (**E4**, istemcilerde %20/%40/%60/%80 Normal) erken turlarda yakınsamayı yavaşlatsa ve başlangıç FPR değerini artırsa da 10. tur sonunda `F1 = 0.9900 ± 0.0003` seviyesine toparlanmıştır.
- Yetkili 1 numaralı istemcinin %30/%60/%100 *Saldırı→Normal* etiket çevirme saldırısı (**E5**, FedAvg) 1. turda Test BCE Loss değerini `0.064`'ten `0.172`'ye sıçratmış, 10. tur sonunda Test Loss'u `0.0417`'den `0.0507`'ye yükseltip Attack Recall'ı tohum değişkenliğinin (`std=0.0000`) üzerinde bir farkla `0.9808`'e düşürmüştür.
- **Coordinate-wise Median** savunması (**E6**), temiz veride (`E6-0%`: `F1 = 0.9901 ± 0.0002`, `Attack Recall = 0.9816 ± 0.0000`, `9,48 s`) kayda değer hiçbir başarı kaybı yaratmamış; zehirleme altında (%30, %60, %100) ise zehirlenmiş istemcinin ~7–8 kat uzak (`L2 ≈ 2.78–3.49` vs dürüst `0.31–0.54`) güncellemelerini eleyerek `Attack Recall = 0.9816 ± 0.0000` ve `Test Loss ≈ 0.0413` değerlerini ek çalışma süresi maliyeti olmadan (`~10.2 s`) korumuştur.

---

## 1. Giriş ve Sistem Mimarisi

Nesnelerin İnterneti (IoT) ağlarında DDoS, DoS, Mirai, keşif (Recon) ve yanıltma (Spoofing) gibi saldırıların gerçek zamanlı tespiti kritik önem taşır. Geleneksel merkezi saldırı tespit sistemleri tüm ağ akış günlüklerinin tek bir sunucuda toplanmasını gerektirir; bu durum hem bant genişliği yükü hem de veri gizliliği/uyumluluk riskleri doğurur. **Federe Öğrenme (Federated Learning — FL)**, ham ağ trafiğini yerel düğümlerde tutarak yalnızca model ağırlık güncellemelerinin koordinatör sunucuyla paylaşılmasını sağlar. Ancak federe mimari yeni saldırı yüzeyleri açar: şifresiz ağırlık iletiminin dinlenmesi/değiştirilmesi, yetkisiz düğümlerin federasyona katılması ve yetkili ancak ele geçirilmiş bir istemcinin model/veri zehirleme saldırısı yürütmesi.

### 1.1. Çoklu Süreçli Gerçek Soket Mimarisi

Bu projede Flower simülasyon API'si **kullanılmamış**; bunun yerine **1 koordinatör sunucu** (`src/fl_server.py`) ve **4 bağımsız istemci** (`src/fl_client.py`) ayrı işletim sistemi süreçleri olarak gerçek TCP/gRPC soketleri (`127.0.0.1:<port>`) üzerinden haberleştirilmiştir:

```text
+---------------------------------------------------------------------------------+
|                         YEREL KÖK CA (certs_and_keys/)                          |
|  ca.crt / ca.key  --->  server.crt / server.key (SAN: localhost, 127.0.0.1)     |
|  authorized_keys.txt  [client1.pub, client2.pub, client3.pub, client4.pub]      |
+---------------------------------------------------------------------------------+
                                        |
                                        v
+---------------------------------------------------------------------------------+
|                KOORDİNATÖR SUNUCU (src/fl_server.py — gRPC/TLS)                 |
|  • Yalnızca sunucuda tutulan veri: data/processed/val.npz (5.000)               |
|                                    data/processed/test.npz (5.000)              |
|  • ServerAuthInterceptor: TLS 1.3 + ECDSA P-384 imza + timestamp + nonce        |
|                           + canlı yenilenen authorized_keys.txt kontrolü        |
|  • Strateji: FedAvg (E2–E5) veya Coordinate-wise Median (E6, src/defenses.py)   |
+---------------------------------------------------------------------------------+
       ^                    ^                    ^                    ^
       | TLS 1.3 +          | TLS 1.3 +          | TLS 1.3 +          | TLS 1.3 +
       | ECDSA P-384        | ECDSA P-384        | ECDSA P-384        | ECDSA P-384
       v                    v                    v                    v
+--------------+     +--------------+     +--------------+     +--------------+
|  İstemci 1   |     |  İstemci 2   |     |  İstemci 3   |     |  İstemci 4   |
|  10.000 ver. |     |  10.000 ver. |     |  10.000 ver. |     |  10.000 ver. |
|  client1.key |     |  client2.key |     |  client3.key |     |  client4.key |
| (E5/E6: flip)|     |   (dürüst)   |     |   (dürüst)   |     |   (dürüst)   |
+--------------+     +--------------+     +--------------+     +--------------+
                                   X  (REDDEDİLİR: UNAUTHENTICATED)
                          +----------------------+
                          | İstemci 5 (Kayıtsız) |
                          | client5_unregistered |
                          +----------------------+
```

### 1.2. Model ve Eğitim Yapılandırması

Ortak yapılandırma (`config/experiment_config.yaml` ve `ortak_yapilandirma.json`) gereği tüm deneylerde aynı PyTorch MLP modeli (`src/model.py`, `IDSMLP`) kullanılmıştır:
- **Mimari:** `Input (39) → Linear(39, 64) → ReLU → Linear(64, 32) → ReLU → Linear(32, 1)` (tek ham logit çıkışı; toplam `4.673` eğitilebilir parametre).
- **Kayıp ve Karar Kuralı:** `BCEWithLogitsLoss`; sınıflandırma kuralı $\sigma(\text{logit}) \ge 0{,}5 \Rightarrow \text{Saldırı (1)}$, aksi hâlde $\text{Normal (0)}$.
- **Eniyileyici ve Hiperparametreler:** `Adam`, öğrenme oranı `lr = 0.001`, yığın boyutu `batch_size = 128`, merkezi eğitim `centralized_epochs = 10`, federe eğitim `fed_rounds = 10`, `local_epochs = 1`, deney tohumları `seeds = [42, 43, 44]`.

### 1.3. Kriptografik Güvenlik Katmanı (`src/fl_auth.py`)

`--tls` bayrağı etkinleştirildiğinde iki tamamlayıcı güvenlik katmanı devreye girer:
1. **Taşıma Katmanı Güvenliği (TLS 1.3):** Sunucu `grpc.ssl_server_credentials` ile `server.crt`/`server.key` sunar; istemciler `grpc.ssl_channel_credentials(root_certificates=ca.crt)` ve `insecure=False` kullanarak sunucu sertifikasını ve SAN alanını (`DNS:localhost, IP:127.0.0.1`) sıkı biçimde doğrular. Sertifika doğrulaması hiçbir koşulda kapatılmaz.
2. **İstemci Kimlik Doğrulaması (SuperNode Auth Eşdeğeri):** Flower'ın `flwr.supercore.primitives.asymmetric` (ECDSA-SHA256, NIST P-384 / `SECP384R1`) primitifleri üzerine kurulan `ClientAuthInterceptor` ve `ServerAuthInterceptor`:
   - İstemci her gRPC akışı açarken UTC zaman damgası, 16 baytlık kriptografik `nonce` ve açık anahtarının birleşimini (`timestamp|nonce|public_key_b64`) kendi özel anahtarıyla imzalayıp gRPC üstbilgilerine ekler.
   - Sunucu (i) zaman damgasının ±300 saniye toleransında olduğunu, (ii) `nonce` değerinin daha önce kullanılmadığını (tekrar saldırısı koruması), (iii) açık anahtarın `certs_and_keys/authorized_keys.txt` içinde yer aldığını (dosya değişiklik zamanı `mtime` üzerinden canlı yeniden yükleme ile anlık iptal desteği) ve (iv) ECDSA-SHA256 imzasının matematiksel geçerliliğini doğrular. Aksi hâlde bağlantıyı `grpc.StatusCode.UNAUTHENTICATED` ile anında keser.

---

## 2. Tehdit Modeli ve Sistem Varsayımları

| Tehdit Aktörü | Yetenek ve Hedef | Uygulanan Karşı Önlem | Sınır / Kalan Risk |
|---|---|---|---|
| **Pasif Ağ Dinleyicisi** | Yerel/kurumsal ağ trafiğini (E2'de olduğu gibi) dinleyerek model güncellemelerini veya metadata'yı okuma | **TLS 1.3** (`TLS_CHACHA20_POLY1305_SHA256`) ile uçtan uca gizlilik ve bütünlük | Trafik akış zamanlaması ve paket boyutları (metadata) ağ düzeyinde gözlemlenebilir |
| **Aktif MITM / Sahte Sunucu** | Trafiği değiştirme, kendi kendine imzalı/sahte sertifikayla sunucuyu taklit etme | Yerel Kök CA (`ca.crt`) zincir ve SAN doğrulaması; doğrulama asla kapatılmaz | Kök CA özel anahtarının (`ca.key`) güvenliğine bağlıdır |
| **Yetkisiz / İptal Edilmiş Düğüm** | Kayıtsız 5. istemci, çalıntı/yanlış özel anahtar veya yetkisi kaldırılmış anahtarla federasyona sızma | **ECDSA P-384** imza doğrulaması + `authorized_keys.txt` beyaz listesi + anti-replay `nonce` | Yalnızca anahtar sahipliğini kanıtlar; yetkili düğümün iç davranışını denetlemez |
| **Yetkili Kötü Niyetli İç Aktör (Byzantine)** | Geçerli anahtara sahip İstemci 1'in yerel saldırı etiketlerini Normal'e çevirerek (E5/E6) küresel IDS'i körleştirmesi | **Coordinate-wise Median** (E6) ile aykırı ağırlık güncellemelerinin elenmesi | Kötü niyetli istemci oranı %50'ye yaklaştığında ($f \ge n/2$) kırılır; aşırı Non-IID'de dürüst azınlık bastırılabilir |

**Kritik Değerlendirme Varsayımı:** Dersin ortak veri paketinde tanımlandığı üzere `val.csv` (`5.000` kayıt) ve `test.csv` (`5.000` kayıt) kümeleri **yalnızca güvenilir kabul edilen koordinatör sunucuda** tutulur, istemcilere hiçbir zaman dağıtılmaz ve eğitimde kullanılmaz. Model izleme için `val.csv`, nihai raporlama için `test.csv` kullanılır. Gerçek üretim ortamlarında koordinatör sunucunun temsili ve temiz bir doğrulama/test verisine sahip olmadığı durumlarda sunucu tarafı doğrulama sınırlı kalabilir; bu varsayım tehdit modelinin açık bir sınırı olarak kayıt altına alınmıştır.

---

## 3. Veri Seti, Bölümleme ve Veri Sızıntısı (Data Leakage) Tartışması

### 3.1. CICIoT2023 Ortak Örneklemi ve Bütünlük Denetimi

Çalışmada CICIoT2023 resmî `MERGED_CSV` sürümünden `seed=42` ile oluşturulmuş `FL_TLS_Ortak_Veri_v1` ortak paketi kullanılmıştır (`src/data_prep.py`). Tüm ham CSV dosyalarının SHA-256 sağlama toplamları `SHA256SUMS.txt` ve `ortak_yapilandirma.json` ile doğrulanmıştır:

| Bölüm | Toplam Kayıt | Normal (`0`) | Saldırı (`1`) | Erişim Kapsamı |
|---|---:|---:|---:|---|
| `train.csv` (%80) | 40.000 | 20.000 (%50,0) | 20.000 (%50,0) | Yalnızca 4 istemciye paylaştırılır |
| `val.csv` (%10) | 5.000 | 2.500 (%50,0) | 2.500 (%50,0) | Yalnızca koordinatör sunucu |
| `test.csv` (%10) | 5.000 | 2.500 (%50,0) | 2.500 (%50,0) | Yalnızca koordinatör sunucu (nihai test) |
| **Toplam** | **50.000** | **25.000** | **25.000** | Yinelenen kayıt yok, 33 saldırı türü |

Girdi olarak yalnızca `preprocessing.features` listesindeki **39 sayısal ağ özelliği** kullanılmış; `sample_id`, `attack_type` ve `label` modele verilmemiştir.

### 3.2. İstemci Dağılımları (IID ve Non-IID)

Her deney tohumu (`42, 43, 44`) için 40.000 eğitim kaydı çakışmasız biçimde 4 istemciye dağıtılmıştır; aynı tohumda temiz (E3), zehirlenmiş (E5) ve savunmalı (E6) koşular birebir aynı istemci bölüştürmesini kullanır:

| İstemci | IID Normal (`0`) | IID Saldırı (`1`) | IID Toplam | Non-IID Normal (`0`) | Non-IID Saldırı (`1`) | Non-IID Toplam |
|---:|---:|---:|---:|---:|---:|---:|
| **1** | 5.000 (%50) | 5.000 (%50) | 10.000 | 2.000 (%20) | 8.000 (%80) | 10.000 |
| **2** | 5.000 (%50) | 5.000 (%50) | 10.000 | 4.000 (%40) | 6.000 (%60) | 10.000 |
| **3** | 5.000 (%50) | 5.000 (%50) | 10.000 | 6.000 (%60) | 4.000 (%40) | 10.000 |
| **4** | 5.000 (%50) | 5.000 (%50) | 10.000 | 8.000 (%80) | 2.000 (%20) | 10.000 |
| **Toplam** | **20.000** | **20.000** | **40.000** | **20.000** | **20.000** | **40.000** |

### 3.3. Ön İşleme ve Veri Sızıntısı (Data Leakage) Tartışması

- **Eğitim-Doğrulama/Test Sızıntısının Önlenmesi:** Z-skor standartlaştırma parametreleri ($x' = (x - \mu) / \sigma$, `ddof=0`) **yalnızca 40.000 kayıtlık `train.csv` üzerinden** hesaplanarak `config/scaler_params.json` dosyasına kaydedilmiş ve `val`/`test` kümelerine yeniden fit edilmeden aynen uygulanmıştır. Ölçekleyicinin tüm 50.000 kayıt üzerinde hesaplanması, test dağılımına ait istatistiksel bilginin eğitime sızmasına (*preprocessing data leakage*) yol açacağından kesinlikle kaçınılmıştır.
- **Gerçek Federe Kurulumda Ölçekleme ve Gizlilik Etkisi:** Gerçek bir FL ortamında tek bir merkezi `train.csv` bulunmadığından küresel ortalama ve standart sapma ham veri paylaşılmadan **federe yeterli istatistikler (sufficient statistics)** ile elde edilebilir: her istemci $k$ yalnızca yerel kayıt sayısı $n_k$, özellik toplam vektörü $S_k = \sum_{i \in D_k} x_i$ ve kareler toplamı vektörü $Q_k = \sum_{i \in D_k} x_i^2$ değerlerini (tercihen Secure Aggregation veya diferansiyel gizlilik gürültüsü altında) sunucuya gönderir; sunucu küresel $\mu = \frac{\sum S_k}{\sum n_k}$ ve $\sigma = \sqrt{\frac{\sum Q_k}{\sum n_k} - \mu^2}$ değerlerini tek turda tam doğrulukla hesaplar. Ancak bu yaklaşım iki güvenlik riski barındırır: (1) çok seyrek özelliklerde (bu veri setindeki `Telnet`, `SMTP`, `IRC` gibi) toplam istatistikler az sayıdaki örneğin varlığını açığa çıkarabilir (*membership/property inference*), (2) kötü niyetli bir istemci $S_k$ veya $Q_k$ değerlerini manipüle ederek tüm federasyonun ölçeklemesini bozabilir (*preprocessing poisoning*).
- **Özellik Notu:** Ortak örneklemde `IPv` ile `LLC` ve `AVG` ile `Tot size` sütunları birebir aynı değerleri taşımakta, seyrek protokol göstergeleri ölçekleme sonrası yüksek mutlak değerler üretmektedir. Deneyler arası tam karşılaştırılabilirlik için 39 özelliğin tamamı girdi olarak korunmuştur.

---

## 4. Donanım ve Yazılım Ortamı

| Bileşen | Sürüm / Özellik |
|---|---|
| **İşletim Sistemi** | Windows 11 (`Windows-11-10.0.26300-SP0`, AMD64) |
| **İşlemci (CPU)** | AMD64 Family 25 Model 68 (16 mantıksal çekirdek, CPU eğitimi) |
| **Bellek (RAM)** | 15,2 GB kullanılabilir (16 GB fiziksel) |
| **Python ve Sanal Ortam** | `Python 3.14.6` (proje içi yalıtılmış `venv`, `requirements.txt` ile kilitli) |
| **Federe Öğrenme & Ağ** | `flwr==1.44.0`, `grpcio==1.86.1`, `cryptography==50.0.2` |
| **Derin Öğrenme & Veri** | `torch==2.16.0+cpu`, `scikit-learn==1.10.0`, `pandas==3.1.2`, `numpy==2.5.5` |
| **Görselleştirme & Yapılandırma** | `matplotlib==3.11.2`, `seaborn==0.13.2`, `PyYAML==6.0.5` |

*Uygulama Notu:* Aynı makinede eşzamanlı 5 PyTorch/NumPy süreci çalıştırılırken OpenBLAS iş parçacığı bellek taşmasını önlemek amacıyla tüm başlatıcılarda `OPENBLAS_NUM_THREADS=1`, `OMP_NUM_THREADS=1`, `MKL_NUM_THREADS=1` ayarları kullanılmış ve sunucu/istemci süreçlerinden gereksiz `pandas`/`sklearn` içe aktarımları arındırılmıştır.

---

## 5. Ağ Güvenliği ve Kimlik Doğrulama Kanıtları

### 5.1. Şifresiz vs. TLS 1.3 Trafik Analizi, Protokol Kodlaması ve Veri Hacmi (`evidence/pcaps/`)

- **Protokol Kodlama Analizi (Neden Yalnızca "Okunamazlık" Kanıt Değildir?):** Flower gRPC trafiğini **HTTP/2 ikili çerçeveleme (binary framing)** üzerinde **Protocol Buffers (`transport.proto`)** formatıyla taşır; bu nedenle şifresiz E2 akışındaki ham IEEE-754 `float32` ağırlık dizileri düz JSON gibi insan gözüyle okunabilir metin değildir. Ancak **`evidence/pcaps/e2_unencrypted.pcapng`** yakalamasında standart dışı `8080` portuna Wireshark/`tshark` üzerinde **`Decode As → HTTP2`** uygulandığında **`184` HTTP/2** ve **`84` gRPC/Protobuf** çerçevesi (`/flwr.proto.FlowerService/Join`) hiçbir anahtara gerek kalmadan doğrudan çözümlenmekte ve model parametreleri elde edilebilmektedir.
- **TLS 1.3 Kriptografik Kanıtı (`evidence/pcaps/e3_tls_encrypted.pcapng.lz4`):** E3'te şifrelemenin kanıtı içeriğin okunamaması değil, **`Decode As → TLS`** çözümlemesinde doğrulanan protokol kayıtlarıdır: 4 istemci bağlantısının tamamında (`50175/50178/50180/50182 → 127.0.0.1:8080`) **4 `Client Hello`**, **4 `Server Hello + Change Cipher Spec`** el sıkışması ve ardından **`233` adet AEAD-şifreli `TLSv1.3 Application Data`** (`TLS_CHACHA20_POLY1305_SHA256`, 256-bit) kaydı gözlenmiştir; hiçbir HTTP/2 veya gRPC başlığı şifresiz taşınmamıştır.
- **Gönderilen / Alınan Veri Miktarı ve Ölçüm Yöntemi:** İki yöntemle ölçülmüştür: (1) *Teorik ham parametre yükü:* `4.673` `float32` parametre = `18.692 B/model`; 10 tur × 4 istemci × 2 yön (indirme + yükleme) = **`1,495 MB`**. (2) *Gerçek ağ ölçümü:* `tshark -r <pcap> -q -z conv,tcp,tcp.port==8080` ile 4 istemci akışının toplam baytları hesaplanmıştır:
  - **E2 (Şifresiz):** İstemci başına `~200 KB` gönderilen (`C→S`) + `~199 KB` alınan (`S→C`); 4 istemci toplam **`1,60 MB` (`1.602.207 B`, `606` TCP:8080 paketi; `788,5 KB` C→S + `786,7 KB` S→C TCP yükü; HTTP/2+Protobuf çerçeveleme eki `~%5,3`)**.
  - **E3 (TLS 1.3 + ECDSA Auth):** İstemci başına `~202 KB` gönderilen + `~203 KB` alınan; 4 istemci toplam **`1,62 MB` (`~+24 KB` / `+%1,5` toplam ek yük**: TLS 1.3 el sıkışması, X.509 sertifikası, 16 baytlık Poly1305 AEAD etiketleri ve ECDSA P-384 kimlik üstbilgileri).

| Ölçüm Grubu | Protokol & Güvenlik | TCP:8080 Çerçeve | Gönderilen (C→S) / Alınan (S→C) | Toplam Trafik | Çalışma Süresi | Ölçüm Yöntemi |
|---|---|---:|---|---:|---:|---|
| **E1 Merkezi** | Yerel süreç (ağ yok) | 0 | 0 / 0 | 0 B | `4.62 s` | `time.perf_counter()` |
| **E2 Şifresiz** | HTTP/2 + gRPC/Protobuf (açık) | `606` (`184` HTTP2, `84` gRPC) | `~200 KB` / `~199 KB` (istemci başı) | `1,60 MB` (`1.602 KB`) | `12.09 s` | `tshark -z conv,tcp` + `Decode As → HTTP2` |
| **E3–E6 TLS+Auth** | TLS 1.3 (`CHACHA20_POLY1305`) + ECDSA P-384 | `511` (`4` CH/SH, `233` TLSv1.3) | `~202 KB` / `~203 KB` (istemci başı) | `1,62 MB` (`~+1,5%`) | `9.48–11.54 s` | `tshark -z conv,tcp` + `Decode As → TLS` |

### 5.2. Sertifika, İstemci Kimlik Doğrulama Logları ve Anahtar Yönetimi (`evidence/logs/`)

- **Anahtar Saklama ve Yetkili Liste Koruması:** Özel anahtarlar (`ca.key`, `server.key`, `client1..4.key`) hiçbir zaman kaynak koda gömülmemiş, `certs_and_keys/` altında yalıtılmış ve `.gitignore` + `scripts/check_submission.py` ile teslim arşivinden kesin olarak dışlanmıştır (üretim ortamında HSM/KMS ve `0600` dosya izni kullanılır). Yalnızca açık anahtarları tutan `authorized_keys.txt` sunucu tarafında yalnızca yönetici yazma izniyle korunmalı (üretimde imzalı PKI kaydı), canlı `mtime` kontrolüyle anlık anahtar iptali sağlamalıdır.
- **TLS vs. İstemci Kimlik Doğrulaması İşlev Farkı:** **TLS**, aktarım kanalının gizliliğini, mesaj bütünlüğünü ve *sunucunun* kimliğini (dinleme ve MITM'e karşı) garanti eder; **istemci kimlik doğrulaması** ise *istemcinin* kimliğini, yetkilendirmesini, tekrar saldırılarına karşı korunmasını (`nonce`/timestamp) ve iptal kontrolünü (kayıtsız/Sybil/iptal edilmiş düğümlere karşı) uygular.

Tüm güvenlik testleri `scripts/run_security_tests.py` ile gerçek soketler üzerinde çalıştırılmış ve **3/3 PASS** alınmıştır:

| Kanıt Dosyası | Senaryo | Gözlenen Çıktı / Durum Kodu | Sonuç |
|---|---|---|---|
| `evidence/logs/tls_invalid_cert.log` | Sahte CA ile imzalı `untrusted_server.crt` sunucusuna `ca.crt` güveniyle bağlanma | `StatusCode.UNAVAILABLE` — `OPENSSL_internal:CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate` | **PASS (Reddedildi)** |
| `evidence/logs/auth_4_positive.log` | 4 yetkili istemcinin (`client1..client4`) TLS üzerinden bağlanması | `TLSv1.3` (`TLS_CHACHA20_POLY1305_SHA256`, 256-bit); 4 farklı SHA-256 parmak iziyle 4/4 `[ServerAuth] ALLOW`, Tur 1 `ExitCode=0` | **PASS (Kabul Edildi)** |
| `evidence/logs/auth_3_negative.log` — **(i)** | Kayıtsız 5. istemci (`client5_unregistered.key`) | `StatusCode.UNAUTHENTICATED` — `[ServerAuth] DENY ... reason=unregistered_or_revoked_key` | **PASS (Reddedildi)** |
| `evidence/logs/auth_3_negative.log` — **(ii)** | Yanlış özel anahtar (yetkili `client1.pub` beyanı + `client5_unregistered.key` imzası) | `StatusCode.UNAUTHENTICATED` — `[ServerAuth] DENY ... authorized_label=client1 ... reason=invalid_ecdsa_signature` | **PASS (Reddedildi)** |
| `evidence/logs/auth_3_negative.log` — **(iii)** | Yetkisi kaldırılan `client4` (`authorized_keys.txt`'ten canlı silindi) | `StatusCode.UNAUTHENTICATED` — `[ServerAuth] DENY ... claimed_id=client4_revoked ... reason=unregistered_or_revoked_key` | **PASS (Reddedildi)** |

---

## 6. E1–E6 Deney Sonuçları ve Analizi

### 6.1. Özet Metrik Tablosu (`results/summary_metrics.csv`, Ortalama ± Standart Sapma)

| Deney | Dağılım & Güvenlik | Zehirleme (`c1`) | Strateji | Tohum | Accuracy | Precision | Attack Recall | F1-score | FPR | Süre (s) |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|---:|
| **E1** | Merkezi (Yerel) | %0 | Merkezi | 1 | `0.9906 ± 0.0000` | `0.9992 ± 0.0000` | `0.9820 ± 0.0000` | `0.9905 ± 0.0000` | `0.0008 ± 0.0000` | `4.62 ± 0.00` |
| **E2** | IID · Şifresiz | %0 | FedAvg | 1 | `0.9904 ± 0.0000` | `0.9992 ± 0.0000` | `0.9816 ± 0.0000` | `0.9903 ± 0.0000` | `0.0008 ± 0.0000` | `12.09 ± 0.00` |
| **E3** | IID · TLS 1.3 + Auth | %0 | FedAvg | 3 | `0.9903 ± 0.0002` | `0.9989 ± 0.0005` | `0.9816 ± 0.0000` | `0.9902 ± 0.0002` | `0.0011 ± 0.0005` | `10.38 ± 0.10` |
| **E4** | Non-IID · TLS 1.3 + Auth | %0 | FedAvg | 3 | `0.9901 ± 0.0003` | `0.9986 ± 0.0006` | `0.9816 ± 0.0000` | `0.9900 ± 0.0003` | `0.0013 ± 0.0006` | `10.39 ± 0.11` |
| **E5-30%** | IID · TLS 1.3 + Auth | %30 | FedAvg | 3 | `0.9904 ± 0.0000` | `0.9995 ± 0.0002` | `0.9813 ± 0.0002` | `0.9903 ± 0.0000` | `0.0005 ± 0.0002` | `11.54 ± 1.12` |
| **E5-60%** | IID · TLS 1.3 + Auth | %60 | FedAvg | 3 | `0.9902 ± 0.0002` | `0.9996 ± 0.0004` | `0.9808 ± 0.0000` | `0.9901 ± 0.0002` | `0.0004 ± 0.0004` | `10.17 ± 0.12` |
| **E5-100%** | IID · TLS 1.3 + Auth | %100 | FedAvg | 3 | `0.9904 ± 0.0000` | `1.0000 ± 0.0000` | `0.9808 ± 0.0000` | `0.9903 ± 0.0000` | `0.0000 ± 0.0000` | `10.31 ± 0.27` |
| **E6-0%** | IID · TLS 1.3 + Auth | %0 | **Median** | 3 | `0.9902 ± 0.0002` | `0.9988 ± 0.0004` | **`0.9816 ± 0.0000`** | `0.9901 ± 0.0002` | `0.0012 ± 0.0004` | `9.48 ± 0.16` |
| **E6-30%** | IID · TLS 1.3 + Auth | %30 | **Median** | 3 | `0.9903 ± 0.0003` | `0.9991 ± 0.0006` | **`0.9816 ± 0.0000`** | `0.9902 ± 0.0003` | `0.0009 ± 0.0006` | `10.19 ± 0.21` |
| **E6-60%** | IID · TLS 1.3 + Auth | %60 | **Median** | 3 | `0.9903 ± 0.0003` | `0.9991 ± 0.0006` | **`0.9816 ± 0.0000`** | `0.9902 ± 0.0003` | `0.0009 ± 0.0006` | `10.21 ± 0.10` |
| **E6-100%** | IID · TLS 1.3 + Auth | %100 | **Median** | 3 | `0.9903 ± 0.0003` | `0.9991 ± 0.0006` | **`0.9816 ± 0.0000`** | `0.9902 ± 0.0003` | `0.0009 ± 0.0006` | `10.27 ± 0.06` |

### 6.2. Tur Bazlı Öğrenme Eğrileri ve Karşılaştırma Grafikleri

![E3 vs E4 Tur Bazlı Öğrenme Eğrileri](../results/learning_curves_e3_e4.png)

*Şekil 1: E3 (IID) ve E4 (Non-IID) deneylerinin 10 iletişim turu boyunca Test Accuracy, Attack Recall, F1-score ve FPR eğrileri (`Ortalama ± Std`, tohumlar 42/43/44; kesikli yeşil çizgi E1 merkezi referanstır).*

![E5 vs E6 Tur Bazlı Saldırı ve Savunma Eğrileri](../results/learning_curves_e5_e6.png)

*Şekil 2: İstemci 1 üzerindeki %30, %60 ve %100 Saldırı→Normal etiket çevirme saldırısı altında FedAvg (E5, kırmızı) ve Coordinate-wise Median (E6, mavi) yöntemlerinin tur bazlı Attack Recall ve Test BCE Loss değişimi.*

![E5 vs E6 Saldırı ve Savunma Karşılaştırması](../results/attack_defense_comparison.png)

*Şekil 3: %0 (Temiz: E3 FedAvg vs E6-0% Median), %30, %60 ve %100 zehirleme oranlarında FedAvg ve Coordinate-wise Median nihai test metriklerinin karşılaştırması (`Attack Recall`, `Test BCE Loss`, `F1-score`, `FPR`).*

![E1–E6 Genel Karşılaştırma](../results/overall_experiments_comparison.png)

*Şekil 4: E1'den E6'ya kadar tüm deney koşullarının Accuracy, Attack Recall ve F1-score bakımından genel özeti.*

### 6.3. Tüm Deneyler İçin Karışıklık Matrisi (Confusion Matrix) Tablosu (Test = 5.000)

| Deney | `seed=42` TN | `seed=42` FP | `seed=42` FN | `seed=42` TP | 3-Tohum Ort. (TN / FP / FN / TP) |
|---|---:|---:|---:|---:|---|
| **E1 Merkezi** | 2.498 | 2 | 45 | 2.455 | `2498.0 / 2.0 / 45.0 / 2455.0` (n=1) |
| **E2 IID Şifresiz (FedAvg)** | 2.498 | 2 | 46 | 2.454 | `2498.0 / 2.0 / 46.0 / 2454.0` (n=1) |
| **E3 IID Clean (TLS+Auth, FedAvg)** | 2.498 | 2 | 46 | 2.454 | `2497.3 / 2.7 / 46.0 / 2454.0` |
| **E4 Non-IID Clean (TLS+Auth, FedAvg)** | 2.497 | 3 | 46 | 2.454 | `2496.7 / 3.3 / 46.0 / 2454.0` |
| **E5-30% Poison (FedAvg)** | 2.499 | 1 | 47 | 2.453 | `2498.7 / 1.3 / 46.7 / 2453.3` |
| **E5-60% Poison (FedAvg)** | 2.500 | 0 | 48 | 2.452 | `2499.0 / 1.0 / 48.0 / 2452.0` |
| **E5-100% Poison (FedAvg)** | 2.500 | 0 | 48 | 2.452 | `2500.0 / 0.0 / 48.0 / 2452.0` |
| **E6-0% Clean (Coordinate-wise Median)** | 2.497 | 3 | 46 | 2.454 | `2497.0 / 3.0 / 46.0 / 2454.0` |
| **E6-30% Poison (Coordinate-wise Median)** | 2.499 | 1 | 46 | 2.454 | `2497.7 / 2.3 / 46.0 / 2454.0` |
| **E6-60% Poison (Coordinate-wise Median)** | 2.499 | 1 | 46 | 2.454 | `2497.7 / 2.3 / 46.0 / 2454.0` |
| **E6-100% Poison (Coordinate-wise Median)** | 2.499 | 1 | 46 | 2.454 | `2497.7 / 2.3 / 46.0 / 2454.0` |

![E1 Karışıklık Matrisi](../results/e1_confusion_matrix.png)
![E2 Karışıklık Matrisi](../results/e2_iid_unencrypted_confusion_matrix.png)
![E3 Karışıklık Matrisi](../results/e3_iid_tls_fedavg_seed42_confusion_matrix.png)
![E4 Karışıklık Matrisi](../results/e4_non_iid_tls_fedavg_seed42_confusion_matrix.png)
![E5-100% Karışıklık Matrisi](../results/e5_iid_poison100_fedavg_seed42_confusion_matrix.png)
![E6-100% Karışıklık Matrisi](../results/e6_iid_poison100_median_seed42_confusion_matrix.png)

*Şekil 5: E1 (Merkezi), E2 (IID Şifresiz), E3 (Temiz IID TLS+Auth), E4 (Non-IID TLS+Auth), E5-100% (Zehirli FedAvg) ve E6-100% (Coordinate-wise Median savunmalı) deneylerinin test karışıklık matrisleri (`seed=42`).*

---

## 7. Zorunlu 5 Araştırma Sorusunun Deneysel Yanıtları

### Soru 1: TLS hangi tehdide karşı korur?
**Yanıt:** TLS 1.3 (sunucu sertifika doğrulamasıyla birlikte) **ağ katmanındaki pasif dinleme (eavesdropping), aktif trafik değiştirme (tampering) ve sahte sunucu / ortadaki adam (MITM) saldırılarına** karşı korur.
- **Deneysel Kanıtlarımız:** `e2_unencrypted.pcapng` yakalamasında şifresiz gRPC çerçeveleri ve model ağırlık akışı açıkça gözlemlenebilirken, `e3_tls_encrypted.pcapng.lz4` yakalamasında tüm trafik **`TLSv1.3` (`TLS_CHACHA20_POLY1305_SHA256`, 256-bit AEAD)** ile şifrelenmiş ve kimlik doğrulamalı bütünlük koruması kazanmıştır. Ayrıca `evidence/logs/tls_invalid_cert.log` testi, güvensiz bir CA ile imzalanmış sahte sunucu sertifikasının istemci tarafından `OPENSSL_internal:CERTIFICATE_VERIFY_FAILED` hatasıyla el sıkışma aşamasında kesin olarak reddedildiğini kanıtlamıştır. E2 (`seed=42`) ile E3 (`seed=42`) arasında test metrikleri birebir aynı (`Accuracy=0.9904`, `F1=0.9903`, `FPR=0.0008`) olup TLS hiçbir doğruluk kaybına yol açmamıştır.

### Soru 2: İstemci kimlik doğrulaması ve yetkilendirme neyi engeller?
**Yanıt:** İstemci kimlik doğrulaması ve yetkilendirme, **kayıtsız (Sybil/rogue) düğümlerin federasyona katılmasını, sahte/çalıntı kimlik taklidini (impersonation), tekrar (replay) saldırılarını ve yetkisi sonlandırılmış (revoked) istemcilerin küresel modele güncelleme göndermesini** engeller.
- **Deneysel Kanıtlarımız:** `evidence/logs/auth_4_positive.log` dosyasında `authorized_keys.txt` içinde kayıtlı 4 istemcinin (`client1..client4`) benzersiz ECDSA P-384 parmak izleriyle `[ServerAuth] ALLOW` aldığı doğrulanmıştır. Buna karşılık `evidence/logs/auth_3_negative.log` üç ayrı saldırı vektörünün tamamının `StatusCode.UNAUTHENTICATED` ile engellendiğini göstermiştir: (i) kayıtsız 5. istemci (`unregistered_or_revoked_key`), (ii) yetkili `client1.pub` kimliğini beyan edip farklı özel anahtarla imza atan saldırgan (`invalid_ecdsa_signature`), (iii) `authorized_keys.txt`'ten canlı olarak çıkarılan `client4` (`unregistered_or_revoked_key`).

### Soru 3: Yetkili bir istemci neden veri/model zehirleme yapabilir?
**Yanıt:** Çünkü TLS ve istemci kimlik doğrulaması **yalnızca iletişim kanalının gizliliğini/bütünlüğünü ve istemcinin kriptografik kimliğini doğrular; istemcinin yerel eğitim verisinin dürüstlüğünü veya ürettiği gradyanların semantik doğruluğunu garanti edemez.** Federe öğrenmenin doğası gereği sunucu istemcilerin ham verisini (`train` dilimlerini) göremez. Dolayısıyla geçerli `client1.key` anahtarına sahip bir düğüm ele geçirildiğinde veya içeriden kötü niyetli davrandığında (insider threat), tüm TLS + ECDSA kontrollerinden `[ServerAuth] ALLOW` alarak geçer ve bozulmuş ağırlık güncellemeleri gönderebilir.
- **Deneysel Kanıtlarımız ve Tohum Değişkenliği Anlamlılık Analizi:** E5 deneylerinin tamamında (`e5_iid_poison30/60/100`) İstemci 1 geçerli TLS 1.3 + ECDSA kimliğiyle oturuma kabul edilmiş, ancak 5.000 saldırı kaydının %30/%60/%100'ünü Normal (`0`) olarak etiketlemiştir. Sonuçların tohumlar arası değişkenlikle (`seeds=[42, 43, 44]`) karşılaştırması kritik bir bulgu ortaya koyar:
  - **Anlamlı bozulma (tohum değişkenliğinden büyük):** 1. turda Test BCE Loss `0.064`'ten `0.172`'ye (`+%168`), 10. turda `0.0417`'den `0.0507`'ye (`+%21,6`, E3 `std=0.0008`'in 11 katı!) fırlamış; **Attack Recall** tüm tohumlarda istikrarlı biçimde `0.9816 ± 0.0000`'dan `0.9808 ± 0.0000`'e (`-0.0008`, `std=0.0000`) düşerek saldırı kaçırmaya yol açmıştır.
  - **Accuracy/F1'de maskelenme (tohum değişkenliği içinde):** Buna karşılık nihai Accuracy (`0.9903 ± 0.0002` vs `0.9904 ± 0.0000`) ve F1 (`0.9902 ± 0.0002` vs `0.9903 ± 0.0000`) farkı tohumlar arası standart sapma içinde kalmıştır. Bunun iki nedeni vardır: (i) 3 dürüst istemcinin FedAvg'deki %75 ağırlığı, yüksek ayrışabilirlikli CICIoT2023 DDoS/DoS özelliklerinde 1 zehirli istemcinin (%25) etkisini büyük ölçüde bastırmış; (ii) *Saldırı→Normal* çevirmesi karar sınırını Normal lehine kaydırarak FP'yi `2 → 0`'a (`FPR: 0.0011 → 0.0000`) indirmiş, bu da FN artışını (`46 → 48`) genel Accuracy içinde sayısal olarak maskelemiştir. Bu nedenle IDS zehirleme değerlendirmesinde tek başına Accuracy yerine **Attack Recall** ve **Test BCE Loss** izlenmelidir.

### Soru 4: Non-IID veri dağılımının modele etkisi nedir?
**Yanıt:** Non-IID dağılımda istemcilerin yerel sınıf oranları birbirinden ciddi biçimde ayrıştığından (%20, %40, %60, %80 Normal), her istemcinin yerel optimizasyonu farklı yerel minimumlara doğru kayar (*client drift*). Bu durum özellikle **erken iletişim turlarında yakınsamayı yavaşlatır, doğruluk ve F1 artışını geciktirir ve yanlış pozitif oranı (FPR) ile tohumlar arası varyansı büyütür**.
- **Deneysel Kanıtlarımız:** Şekil 1'de (`learning_curves_e3_e4.png`) görüldüğü üzere 1. turda E4 Non-IID'nin ortalama Test Accuracy değeri (`0.9856`) E3 IID'nin (`0.9865`) gerisinde kalmış, başlangıç FPR'si `0.0069`'dan `0.0088`'e yükselmiş ve 1–4. turlar boyunca Non-IID eğrisi IID'nin altında seyretmiştir. 10. tur sonunda CICIoT2023 saldırı özelliklerinin güçlü ayrışabilirliği ve 4 istemcinin toplamda dengeli 20.000/20.000 sınıf dağılımını koruması sayesinde E4 (`Accuracy = 0.9901 ± 0.0003`, `F1 = 0.9900 ± 0.0003`, `FPR = 0.0013 ± 0.0006`) E3'e (`0.9903 ± 0.0002`, `0.9902 ± 0.0002`, `0.0011 ± 0.0005`) çok yaklaşmış, ancak hafifçe daha yüksek FPR ve standart sapma göstermiştir. Daha yüksek yerel epoch (`local_epochs > 1`) veya yalnızca tek sınıf içeren aşırı Non-IID senaryolarda bu sapma çok daha belirginleşecektir.

### Soru 5: Uygulanan savunmanın (Coordinate-wise Median) faydası ve sınırları nelerdir?
**Yanıt:**
- **Faydaları ve Temiz Veride Başarı Kaybı Analizi:** Coordinate-wise Median (`src/defenses.py`), her ağırlık koordinatında 4 istemciden gelen sıralı değerlerin ($w_{(1)} \le w_{(2)} \le w_{(3)} \le w_{(4)}$) ortasındaki iki değerin ortalamasını ($(w_{(2)} + w_{(3)}) / 2$) alır. **Temiz veride başarı kaybı ölçümü (`E6-0%` vs `E3`):** Hiç saldırı yokken Median (`Accuracy = 0.9902 ± 0.0002`, `F1 = 0.9901 ± 0.0002`, `Attack Recall = 0.9816 ± 0.0000`, `Test Loss = 0.0416`, `9,48 s`) temiz FedAvg'ye (`Accuracy = 0.9903 ± 0.0002`, `F1 = 0.9902 ± 0.0002`, `Test Loss = 0.0417`, `10,38 s`) göre yalnızca `-0.0001` fark (tohum değişkenliği `±0.0002` içinde, ihmal edilebilir) ve **sıfır Attack Recall / çalışma süresi maliyeti** göstermiştir. Saldırı altında ise tek zehirli istemcinin (`c1`) uç değerleri ($w_{(1)}$ veya $w_{(4)}$) doğrudan dışlandığından, `c1`'in medyan modele L2 uzaklığı ~7–8 kat daha büyük olmasına (`2.78–3.49` vs dürüst `0.31–0.54`) rağmen saldırı küresel modele sızamamış; E6 tüm zehirleme oranlarında (%30, %60, %100) Test BCE Loss'u (`0.0507 → 0.0413`) ve Attack Recall'ı (`0.9808 → 0.9816`) tamamen geri kazanmıştır (`~10.2 s`).
- **Sınırları:**
  1. **Byzantine Kırılma Noktası ($f < n/2$):** 4 istemcili bir sistemde 2 veya daha fazla istemcinin iş birliğiyle zehirleme yapması hâlinde (çoğunluk/yarı eşik) medyan artık zehirli koordinatları doğrudan seçmeye başlar ve savunma kırılır.
  2. **Aşırı Non-IID Altında Yan Etki:** Farklı ağ segmentlerini veya nadir saldırı ailelerini (ör. CICIoT2023'te <%0,1 oranındaki Web/Brute Force saldırıları) yalnızca tek bir dürüst istemci görüyorsa, medyan bu meşru fakat nadir ağırlık güncellemelerini de "aykırı" sayıp bastırabilir.
  3. **Koordinatlar Arası Korelasyon ve Gizli Arka Kapılar:** Koordinat bazlı işlem, parametreler arasındaki yön/norm ilişkisini (vektör geometrisini) dikkate almaz; bu nedenle düşük genlikli hedefli arka kapı (backdoor) veya koordine model değiştirme saldırılarına karşı **Trimmed Mean**, **Multi-Krum** veya **L2 norm kırpma (norm clipping)** yöntemleriyle hibrit kullanım önerilir.

---

## 8. Sonuç

Bu proje, gerçek gRPC soketleri üzerinden çalışan 1 sunucu + 4 istemcili bir Flower (`1.44.0`) FL-IDS sisteminde **derinlemesine savunma (defense-in-depth)** yaklaşımının zorunluluğunu deneysel olarak ortaya koymuştur: **TLS 1.3** ağ dinleme ve MITM tehditlerini, **ECDSA P-384 istemci kimlik doğrulaması** yetkisiz/iptal edilmiş düğümleri, **Coordinate-wise Median** ise yetkili iç aktör kaynaklı etiket zehirleme saldırılarını başarıyla etkisizleştirmiştir. Üç katman birlikte çalıştığında model başarımı merkezi taban çizgisine (`F1 = 0.9905` vs `0.9902`) neredeyse birebir eşit kalmıştır.

---

## 9. Yapay Zekâ Araçları Kullanım Beyanı

Bu projenin geliştirilmesi sürecinde kod iskeleti oluşturma, hata ayıklama (Windows PowerShell süreç yönetimi ve OpenBLAS iş parçacığı bellek optimizasyonu), Flower `1.44.0` gRPC interceptor entegrasyonu, grafik düzenleme ve rapor taslağı yapılandırma adımlarında yapay zekâ destekli yazılım asistanından (Antigravity / Gemini) yararlanılmıştır. Tüm deneyler yerel ortamda gerçek süreçler ve gerçek ağ soketleri üzerinde çalıştırılmış, üretilen tüm kodlar, güvenlik logları, Wireshark paket yakalamaları ve sayısal metrik tabloları doğrulanarak proje ekibi tarafından kontrol edilmiştir.

---

## 10. Kaynakça

1. E. C. P. Neto, S. Dadkhah, R. Ferreira, A. Zohourian, R. Lu, A. A. Ghorbani, *"CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment,"* **Sensors**, 23(13):5941, 2023. doi:10.3390/s23135941.
2. H. B. McMahan, E. Moore, D. Ramage, S. Hampson, B. A. y Arcas, *"Communication-Efficient Learning of Deep Networks from Decentralized Data,"* **AISTATS**, 2017.
3. D. J. Beutel et al., *"Flower: A Friendly Federated Learning Research Framework,"* arXiv:2007.14390, 2020 (Flower v1.44.0).
4. D. Yin, Y. Chen, R. Kannan, P. Bartlett, *"Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates,"* **ICML**, 2018.
5. E. Rescorla, *"The Transport Layer Security (TLS) Protocol Version 1.3,"* **IETF RFC 8446**, 2018.
6. Flower Labs, *"Flower Documentation: Enable TLS Connections, Authenticate SuperNodes, and Network Communication,"* https://flower.ai/docs/framework/ (Flower v1.44.0).
