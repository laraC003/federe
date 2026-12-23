# Sözlü Savunma Master Rehberi (Sıfırdan Başlayanlar İçin)

> [!IMPORTANT]
> Ödev föyüne göre notun **90 puanı sözlü savunmadan** (*canlı çalıştırma, anlık kod değişikliği ve sorular*), **10 puanı teslimden** gelir. Bu rehber daha önce hiç yapay zekâ modeli eğitmemiş ve terimleri bilmeyen birinin bile projeyi baştan sona anlayıp hocanın her sorusunu ve kod değişikliği isteğini rahatça yanıtlayabilmesi için hazırlandı.

---

## BÖLÜM 1 — Büyük Resim (30 Saniyede Hikâye)

**Günlük hayat benzetmesi:**
4 farklı kurum (veya 4 akıllı bina / hastane) IoT cihazlarına gelen siber saldırıları tespit etmek istiyor.
- **Klasik (Merkezi) yöntem (E1):** 4 kurum tüm ağ kayıtlarını tek bir merkeze gönderir, merkezdeki bilgisayar öğrenir. **Sorun:** Gizli veriler kurum dışına çıkar.
- **Federe Öğrenme (E2–E6):** Hiçbir kurum ham verisini paylaşmaz! Her kurum kendi verisiyle modeli kendi bilgisayarında eğitir, merkezdeki **Koordinatör Sunucu**'ya yalnızca **öğrendiği ders notlarını (4.673 sayı = model ağırlıkları)** gönderir. Sunucu 4 kurumun notlarını birleştirip ortak bir model yapar ve geri dağıtır. Bu döngü **10 tur** tekrarlanır.
- **Ağ Güvenliği (E3):** Notlar ağdan giderken biri dinlemesin/değiştirmesin diye **TLS 1.3** şifrelemesi koyduk. Kapıdan yabancı 5. bir kurum sızamasın diye de **ECDSA P-384 dijital imza + `authorized_keys.txt`** (kimlik doğrulaması) koyduk.
- **İç Tehdit / Zehirleme (E5):** Peki ya kapıdan yasal anahtarla giren **1 numaralı kurumun içi ele geçirilirse** ve bilerek yanlış ders notu gönderirse (*"Saldırılara Normal de!"*)? TLS bunu durduramaz! Standart ortalama (`FedAvg`) kullanırsak model bozulur.
- **Savunma (E6):** Sunucuda ortalama almak yerine **Koordinat Bazlı Medyan (`CoordinateWiseMedian`)** kullanırsak, 4 kurumdan 1'inin uç/bozuk notu otomatik elenir ve ortak model korunur.

```mermaid
flowchart TD
    CA["Yerel Kök CA (ca.crt / ca.key)\n+ authorized_keys.txt (4 Yetkili Açık Anahtar)"] --> SRV
    SRV["Koordinatör Sunucu (src/fl_server.py)\n• Yalnızca sunucuda: val.npz (5.000) & test.npz (5.000)\n• ServerAuthInterceptor: TLS 1.3 + ECDSA + Nonce\n• Birleştirme: FedAvg (E2-E5) veya Median (E6)"]

    SRV <-->|"TLS 1.3 + ECDSA\n(Yalnızca 4.673 ağırlık)"| C1["İstemci 1 (10.000 kayıt)\nclient1.key\n(E5/E6: Saldırı->Normal zehirleme)"]
    SRV <-->|"TLS 1.3 + ECDSA"| C2["İstemci 2 (10.000 kayıt)\nclient2.key (Dürüst)"]
    SRV <-->|"TLS 1.3 + ECDSA"| C3["İstemci 3 (10.000 kayıt)\nclient3.key (Dürüst)"]
    SRV <-->|"TLS 1.3 + ECDSA"| C4["İstemci 4 (10.000 kayıt)\nclient4.key (Dürüst)"]
    C5["İstemci 5 (Kayıtsız)\nclient5_unregistered.key"] -.->|"UNAUTHENTICATED\n(REDDEDİLİR)"| SRV
```

---

## BÖLÜM 2 — Sıfırdan Terimler Sözlüğü

### 2.1. Yapay Zekâ ve Model Eğitimi Terimleri

| Terim | Bu Projedeki Değeri | En Basit Anlamı |
|---|---|---|
| **Veri Seti (Dataset)** | CICIoT2023 (50.000 kayıt) | IoT ağ trafiğinden çıkarılmış 50.000 satırlık Excel/CSV tablosu. Yarısı Normal (25.000), yarısı Saldırı (25.000). |
| **Özellik (Feature)** | **39 sütun** (`Header_Length`, `Rate`, `TCP`, ...) | Modelin bakıp karar verdiği sayısal ipuçları. (`sample_id`, `attack_type`, `label` özellik **değildir**, modele verilmez!) |
| **Etiket (Label)** | `0 = Normal (Benign)`, `1 = Saldırı (Attack)` | Doğru cevap anahtarı. Pozitif sınıf **`1` (Saldırı)**'dır. |
| **Train / Val / Test** | `40.000` (%80) / `5.000` (%10) / `5.000` (%10) | **Train:** Ders çalışılan sorular. **Val:** Deneme sınavı (gidişatı izleriz). **Test:** Gerçek final sınavı (eğitimde hiç görülmez!). |
| **Tabakalı Bölme (Stratified)** | Her bölüm %50 Normal / %50 Saldırı | Veriyi bölerken sınıf dengesini bozmamak (hepsinde yarı yarıya Normal/Saldırı kalır). |
| **Ölçekleme (StandardScaler / Z-skor)** | $x' = (x - \mu) / \sigma$ ([scaler_params.json](file:///c:/Users/asus/Desktop/fl-ids-security-project/config/scaler_params.json)) | Bazı sütunlar `0.001`, bazıları `1.500.000` büyüklüğünde. Hepsini aynı ölçeğe getirmezsek büyük sayılar modeli ezer. |
| **Data Leakage (Veri Sızıntısı)** | `mean`/`scale` sadece `train`'den | Sınav sorularını (`val`/`test`) önceden görmemek! Ölçekleme ortalamasını `test`'i katarak hesaplarsan sınavdan kopya çekmiş olursun. |
| **MLP (Çok Katmanlı Algılayıcı)** | `39 → 64 → 32 → 1` ([model.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py)) | 39 sayıyı alıp 64 ve 32 nöronlu iki ara katmandan geçirerek tek bir sonuç üreten temel yapay sinir ağı. |
| **Ağırlık ($W$) ve Bias ($b$)** | Toplam **4.673 parametre** | Modelin öğrendiği sayılar (`39×64+64 = 2.560`, `64×32+32 = 2.080`, `32×1+1 = 33`). Kaydedilen `.pt` dosyası bu 4.673 sayıdır. |
| **ReLU** | $\max(0, x)$ | Gizli katmanlarda negatif sayıları 0'a çeken aktivasyon fonksiyonu; modelin doğrusal olmayan karmaşık saldırı kalıplarını öğrenmesini sağlar. |
| **Logit & Sigmoid** | Çıktı: 1 ham logit; $\sigma(\text{logit}) \ge 0.5 \Rightarrow$ Saldırı | Model ham bir skor (**logit**, $-\infty$ ile $+\infty$ arası) üretir. **Sigmoid** bunu `0..1` arası olasılığa çevirir; `≥ 0.5` ise Saldırı deriz. |
| **Kayıp Fonksiyonu (Loss)** | `BCEWithLogitsLoss` | Modelin tahmininin gerçek cevaptan ne kadar uzak olduğunu ölçen ceza puanı. **Ne kadar küçükse o kadar iyi** (0'a yakın). |
| **Optimizer & Learning Rate (`lr`)** | `Adam`, `lr = 0.001` | Ceza puanını (`loss`) azaltmak için 4.673 ağırlığı hangi yönde ve ne kadar büyüklükte güncelleyeceğine karar veren algoritma. `lr` adım büyüklüğüdür. |
| **Backpropagation (`loss.backward()`)** | Gradyan hesabı | Hatadan geriye doğru gidip *"hangi ağırlık bu hataya ne kadar sebep oldu?"* hesabını yapar; ardından `optimizer.step()` ağırlıkları düzeltir. |
| **Batch Size** | `128` | Model 40.000 satırı tek seferde değil, 128'erli paketler (batch) halinde görüp her pakette ağırlıkları günceller. |
| **Epoch** | Merkezi: `10`, Yerel: `1` | Modelin elindeki tüm eğitim verisini baştan sona **tam 1 kez** görmesi. |
| **Seed (Rastgele Tohum)** | `[42, 43, 44]` | Başlangıç ağırlıkları ve veri karıştırma rastgeledir; aynı `seed` verince her çalıştırmada birebir aynı sonuç çıkar (tekrarlanabilirlik). 3 farklı tohumla koşup **ortalama ± standart sapma** alırız ki sonuç şansa bağlı olmasın. |

---

### 2.2. Başarım Metrikleri ve Karışıklık Matrisi (Hırsız Alarmı Benzetmesi!)

Modelimiz bir **saldırı alarmı** gibi çalışır (`0 = Normal`, `1 = Saldırı`):

| Kısaltma | Anlamı | Hırsız Alarmı Benzetmesi | E1 Test Değeri (5.000 kayıt) |
|---|---|---|---:|
| **TP** (True Positive) | Saldırıya "Saldırı" dedi | Hırsız girdi, alarm çaldı **(İyi!)** | `2.455` |
| **TN** (True Negative) | Normale "Normal" dedi | Ev sahibi girdi, alarm çalmadı **(İyi!)** | `2.498` |
| **FP** (False Positive) | Normale "Saldırı" dedi | Ev sahibi girdi, alarm **boşuna** çaldı **(Yanlış Alarm!)** | `2` |
| **FN** (False Negative) | Saldırıya "Normal" dedi | Hırsız girdi, alarm **çalmadı** **(Kaçırılan Saldırı — Çok Tehlikeli!)** | `45` |

Bu 4 sayıdan çıkan 5 metrik ([metrics.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L61-L103)):
- **Accuracy (Doğruluk):** $\frac{TP + TN}{\text{Toplam}}$ → Tüm kararların yüzde kaçı doğru? (`%99,06`)
- **Precision (Kesinlik):** $\frac{TP}{TP + FP}$ → "Saldırı!" dediklerinin yüzde kaçı gerçekten saldırı? (`%99,92`)
- **Attack Recall / TPR (Saldırı Yakalama Oranı):** $\frac{TP}{TP + FN}$ → Gerçek saldırıların yüzde kaçını yakalayabildi? **IDS için en kritik metrik!** (`%98,20`)
- **F1-score:** $\frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}}$ → Precision ve Recall'un dengeli ortalaması (`%99,05`).
- **FPR (False Positive Rate — Yanlış Alarm Oranı):** $\frac{FP}{FP + TN}$ → Normal trafiğin yüzde kaçına yanlışlıkla saldırı dedi? **Ne kadar düşükse o kadar iyi!** (`%0,08`)

---

### 2.3. Federe Öğrenme ve Zehirleme / Savunma Terimleri

- **Flower (`flwr==1.44.0`):** Sunucu ile 4 istemci arasındaki gRPC ağ iletişimini, 10 tur döngüsünü ve ağırlık birleştirmeyi yöneten çerçeve. Simülasyon yerine **gerçek TCP soketleri ve 5 ayrı OS süreci** kullandık.
- **Tur (`fed_rounds = 10`) ve Yerel Epoch (`local_epochs = 1`):** Her turda sunucu ortak modeli 4 istemciye yollar → her istemci kendi 10.000 kaydıyla 1 epoch eğitir → güncel 4.673 ağırlığı sunucuya geri yollar → sunucu birleştirip `val`/`test` üzerinde ölçer. `10 tur × 1 yerel epoch` = her istemci verisini toplam 10 kez görmüş olur (E1 ile adil bütçe).
- **IID (Independent and Identically Distributed):** 4 istemcinin hepsinde veri dağılımı aynı: her birinde `5.000 Normal (%50) + 5.000 Saldırı (%50)`.
- **Non-IID:** Gerçek hayattaki gibi her kurumun trafiği farklı! Normal oranları sırasıyla **%20, %40, %60, %80** (Saldırı: %80, %60, %40, %20). Her istemci kendi verisine doğru kaydığı için erken turlarda **client drift** (istemci sapması) oluşur.
- **FedAvg (Federated Averaging):** Sunucu 4 istemcinin ağırlıklarını kayıt sayısına göre ağırlıklı ortalamasını alır: $W_{\text{global}} = \sum_{k=1}^4 \frac{n_k}{N} W_k$. Hepsinde 10.000 kayıt olduğu için her istemcinin payı **%25**'tir.
- **Label Flipping (Etiket Çevirme Zehirlemesi — E5):** Kötü niyetli **İstemci 1**, kendi yerel eğitim verisindeki **Saldırı (`1`)** kayıtlarının **%30, %60 veya %100**'ünü **Normal (`0`)** olarak değiştirir. Amacı: küresel modeli *"saldırılar aslında normaldir"* diye kandırıp saldırı kaçırmasını (FN artışı, Attack Recall düşüşü) sağlamaktır.
- **Coordinate-wise Median (Koordinat Bazlı Medyan — E6):** Ortalama yerine, 4.673 ağırlığın **her biri için ayrı ayrı** 4 istemcinin gönderdiği 4 sayıyı küçükten büyüğe sıralar ($w_{(1)} \le w_{(2)} \le w_{(3)} \le w_{(4)}$) ve **ortadaki ikisinin ortalamasını** $(w_{(2)}+w_{(3)})/2$ alır. 1 zehirli istemcinin aşırı sapmış değeri en uca ($w_{(1)}$ veya $w_{(4)}$) düşüp **otomatik elenir**!

---

### 2.4. Ağ Güvenliği ve Kriptografi Terimleri

- **gRPC / HTTP/2 / Protocol Buffers (Protobuf):** Flower'ın ağda kullandığı ikili (binary) haberleşme protokolü. Şifresiz E2'de bile düz metin (JSON) gibi görünmez; ama bu **şifreli olduğu anlamına gelmez**! Wireshark'ta 8080 portuna **`Decode As → HTTP2`** deyince şifresiz tüm gRPC çağrıları (`/flwr.proto.FlowerService/Join`) ve ağırlıklar anahtarsız okunur.
- **Yerel Kök CA (`ca.crt` / `ca.key`):** Kendi kurduğumuz "noter / nüfus müdürlüğü". Sunucunun sertifikasını (`server.crt`) imzalar. Tüm istemciler `ca.crt`'ye güvenir.
- **SAN (Subject Alternative Name):** Sunucu sertifikasında yazan izinli adresler: `DNS:localhost, IP:127.0.0.1`. İstemci bağlandığı adresin sertifikadaki SAN ile uyuştuğunu zorunlu doğrular.
- **TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`, 256-bit AEAD):** Ağ hattını şifreler ve veri bütünlüğünü korur. Kanıtı "içeriğin okunamaması" değil, Wireshark'ta **`Decode As → TLS`** yapınca görülen `Client Hello`, `Server Hello`, `Change Cipher Spec` el sıkışması ve `233` adet şifreli `TLSv1.3 Application Data` kaydıdır.
- **ECDSA P-384 (`SECP384R1`) Asimetrik Anahtar Çifti:** Her istemcinin bir **özel anahtarı (`.key` — gizli kalır, imza atar)** ve bir **açık anahtarı (`.pub` — sunucudaki `authorized_keys.txt`'ye yazılır, imzayı doğrular)** vardır.
- **Timestamp + Nonce (Tekrar Saldırısı / Replay Koruması):** İstemci her bağlantıda `şu anki saat (UTC) | tek kullanımlık rastgele sayı (nonce) | açık anahtar` metnini özel anahtarıyla imzalar. Sunucu saatin ±300 sn içinde olduğunu ve bu `nonce`'un daha önce kullanılmadığını kontrol eder.
- **Canlı Yetki İptali (Revocation):** Sunucu `authorized_keys.txt` dosyasının değişiklik zamanını (`mtime`) izler; dosyadan bir istemcinin satırı silinir silinmez sunucu yeniden başlatılmadan bile o istemciyi `UNAUTHENTICATED` ile reddeder.
- **TLS vs. İstemci Kimlik Doğrulama Farkı (Hoca kesin sorar!):**
  - **TLS:** Hattı gizler (dinleme engeli), veri bütünlüğünü korur (MITM engeli) ve **sunucunun** gerçek olduğunu kanıtlar.
  - **İstemci Kimlik Doğrulaması:** Bağlanan **istemcinin** yetkili 4 kurumdan biri olduğunu kanıtlar (kayıtsız 5. istemci, yanlış anahtar, iptal edilmiş istemci engeli).
  - **İkisinin de tek başına durduramadığı:** Yetkili ama içeriden bozulmuş **İstemci 1'in veri zehirlemesi (E5)** → Buna karşı **E6 (Medyan)** gerekir!

---

## BÖLÜM 3 — Dosya Dosya Kod Rehberi ("Şu Dosyayı Aç, Anlat!")

| Dosya | Tek Cümlelik Görevi | Hocanın Bakacağı Kritik Satırlar |
|---|---|---|
| [experiment_config.yaml](file:///c:/Users/asus/Desktop/fl-ids-security-project/config/experiment_config.yaml) | Tüm deney ayarlarının merkezi (`seeds=[42,43,44]`, `lr=0.001`, `batch_size=128`, `fed_rounds=10`, `local_epochs=1`, `hidden_dims=[64,32]`) | Kodun içine sabit sayı gömmemek için her script buradan okur. |
| [model.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py) | PyTorch MLP modeli + Loss/Optimizer + Flower dönüşümü | `IDSMLP` ([L13-L45](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py#L13-L45)): `39→64(ReLU)→32(ReLU)→1`. `get_criterion()` ([L65](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py#L65)): `BCEWithLogitsLoss`. `get_optimizer()` ([L72](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py#L72)): `Adam`. `get/set_model_parameters()` ([L80-L96](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/model.py#L80-L96)): PyTorch ağırlıklarını Flower için NumPy listesine çevirir. |
| [metrics.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py) | Tüm metrikler ve Confusion Matrix çizimi | `logits_to_predictions()` ([L27](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L27)): Sigmoid + `>= 0.5` kuralı. `compute_metrics()` ([L61](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L61)): `accuracy`, `precision`, `attack_recall`, `f1`, `fpr`, `tn/fp/fn/tp`. `save_confusion_matrix()` ([L134](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L134)): PNG + CSV kaydeder. |
| [data_prep.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/data_prep.py) | SHA-256 doğrulama, ölçekleme ve 4 istemciye bölme | `verify_common_package_integrity()` ([L67](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/data_prep.py#L67)): SHA-256 kontrolü. `apply_scaler()` ([L110](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/data_prep.py#L110)): `(x - mean) / scale`. `split_iid()` ([L328](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/data_prep.py#L328)): 4×10.000 dengeli. `split_non_iid()` ([L366](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/data_prep.py#L366)): %20/%40/%60/%80 Normal. |
| [centralized_train.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/centralized_train.py) | **E1** merkezi eğitimi | `train_one_epoch()` ([L77-L103](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/centralized_train.py#L77-L103)): `zero_grad → forward → loss → backward → step`. `evaluate_model()` ([L45](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/centralized_train.py#L45)): `torch.no_grad()` ile ağırlık bozmadan `val`/`test` ölçümü. |
| [fl_server.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_server.py) | Flower koordinatör sunucusu | `build_strategy()` ([L190-L216](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_server.py#L190-L216)): `fedavg` veya `median` seçer. `evaluate_fn()` ([L316-L380](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_server.py#L316-L380)): Her tur sonunda sunucudaki `val`/`test` ile ölçüm. `--tls` varsa `start_authenticated_tls_server()`, yoksa `fl.server.start_server()`. |
| [fl_client.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_client.py) | Bağımsız istemci süreci | `apply_label_flipping()` ([L97-L129](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_client.py#L97-L129)): Sadece İstemci 1'de (`L325`: `effective_poison_rate`) Saldırı (`1`) → Normal (`0`) çevirme. `IDSClient.fit()` ([L173-L229](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_client.py#L173-L229)): Küresel ağırlıkları yükle, 1 yerel epoch eğit, güncel ağırlıkları geri yolla. |
| [fl_auth.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_auth.py) | TLS 1.3 + ECDSA P-384 kimlik doğrulama | `ClientAuthInterceptor` ([L134](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_auth.py#L134)): gRPC üstbilgilerine imzalı `timestamp|nonce|pub_key` ekler. `ServerAuthInterceptor._verify_context()` ([L256-L368](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_auth.py#L256-L368)): (1) zaman penceresi, (2) nonce tekilliği, (3) `authorized_keys.txt` üyeliği, (4) ECDSA imza doğrulaması — başarısızsa `UNAUTHENTICATED`! |
| [defenses.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/defenses.py) | **E6** Coordinate-wise Median savunması | `aggregate_coordinate_wise_median()` ([L27-L44](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/defenses.py#L27-L44)): Katman katman `np.median(layer_stack, axis=0)`. `CoordinateWiseMedian.aggregate_fit()` ([L50-L87](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/defenses.py#L50-L87)): Ayrıca her istemcinin medyana L2 uzaklığını loglar (`c1 ≈ 2.8–3.5`, dürüstler `0.3–0.5`). |

---

## BÖLÜM 4 — E1–E6 Sonuçlarının Özeti ve "Hoca Şaşırtan" Bulgu

| Deney | Değişen Tek Şey | Accuracy | Attack Recall | F1-score | FPR | Test Loss | Süre (s) |
|---|---|---:|---:|---:|---:|---:|---:|
| **E1** | Merkezi (baseline) | `0.9906` | `0.9820` | `0.9905` | `0.0008` | `0.0380` | `4.62` |
| **E2** | 4 istemci, IID, **şifresiz** | `0.9904` | `0.9816` | `0.9903` | `0.0008` | `0.0425` | `12.09` |
| **E3** | + **TLS 1.3 + ECDSA Auth** (3 tohum) | `0.9903 ± 0.0002` | `0.9816 ± 0.0000` | `0.9902 ± 0.0002` | `0.0011 ± 0.0005` | `0.0417` | `10.38` |
| **E4** | + **Non-IID** (%20/%40/%60/%80) | `0.9901 ± 0.0003` | `0.9816 ± 0.0000` | `0.9900 ± 0.0003` | `0.0013 ± 0.0006` | — | `10.39` |
| **E5-100%** | + **İstemci 1 %100 Zehirleme** (FedAvg) | `0.9904 ± 0.0000` | **`0.9808 ± 0.0000`** | `0.9903 ± 0.0000` | `0.0000 ± 0.0000` | **`0.0507`** | `10.31` |
| **E6-0%** | **Temiz veride Medyan** (kayıp testi) | `0.9902 ± 0.0002` | **`0.9816 ± 0.0000`** | `0.9901 ± 0.0002` | `0.0012 ± 0.0004` | `0.0416` | `9.48` |
| **E6-100%** | **%100 Zehirleme + Medyan Savunma** | `0.9903 ± 0.0003` | **`0.9816 ± 0.0000`** | `0.9902 ± 0.0003` | `0.0009 ± 0.0006` | **`0.0413`** | `10.27` |

> [!TIP]
> **Hocanın kesin soracağı ince nokta:** *"E5-100%'de Accuracy (`0.9904`) temiz E3'ten (`0.9903`) bile yüksek çıkmış, zehirleme işe yaramamış mı?"*
> **Altın cevabın:** *"Hayır hocam, tam tersi — Accuracy bunu maskeliyor! İstemci 1 saldırılara Normal dediği için model daha çekingen oluyor: Normal trafiğe yanlış alarm vermeyi bırakıyor (`FP: 2 → 0`, `FPR: 0.0000`), bu da Accuracy'yi yukarı itiyor. Ama asıl tehlike **Saldırı Yakalama (Attack Recall)** ve **Test Loss**'ta: Attack Recall her 3 tohumda da `0.9816 → 0.9808`'e düşüyor (`std=0.0000`, yani tohum değişkenliğinden büyük anlamlı bozulma!), Test BCE Loss ise 1. turda `+%168` (`0.064 → 0.172`), 10. turda `+%21,6` (`0.0417 → 0.0507`) bozuluyor. Ayrıca 3 dürüst istemci FedAvg'de %75 ağırlığa sahip olduğu için saldırıyı kısmen dengeliyor. E6 Medyan ise hem Attack Recall'ı (`0.9816`) hem Test Loss'u (`0.0413`) tamamen geri kurtarıyor."*

---

## BÖLÜM 5 — SÖZLÜDE CANLI KOD DEĞİŞİKLİĞİ REHBERİ (En Olası 8 İstek!)

Föyde 90 puanlık sözlünün bir parçası **"kod değişikliği"** olarak geçiyor. Hoca *"Şimdi şunu değiştir, çalıştır görelim"* derse tam nereye dokunacağın aşağıda:

### 1. "Öğrenme oranını (`lr`) veya batch size'ı / gizli katman boyutunu değiştir"
- **Dosya:** [experiment_config.yaml](file:///c:/Users/asus/Desktop/fl-ids-security-project/config/experiment_config.yaml)
- **Değiştirilecek yer:** `lr: 0.001` → ör. `0.01`, `batch_size: 128` → ör. `256`, `hidden_dims: [64, 32]` → ör. `[128, 64]`.
- **Çalıştır:** `.\venv\Scripts\python.exe src\centralized_train.py` (veya `run_federated.ps1 ... -OutputPrefix demo_degisiklik -Tls`).

### 2. "Tur sayısını 3 yap veya yerel epoch'u 2 yap"
- Kod değiştirmeye bile gerek yok, doğrudan komut parametresiyle:
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\run_federated.ps1 -Port 8085 -Rounds 3 -LocalEpochs 2 -Seed 42 -DataMode iid -Strategy fedavg -OutputPrefix demo_r3 -Tls
  ```

### 3. "Karar eşiğini `0.5` yerine `0.7` (veya `0.3`) yap, FPR ve Recall nasıl değişiyor?"
- **Dosya:** [metrics.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L27-L35) ve [metrics.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/metrics.py#L106-L113)
- **Değiştirilecek yer:** `threshold: float = 0.5` değerini `0.7` (daha sıkı → FPR düşer, Recall düşer) veya `0.3` (daha hassas → Recall artar, FPR artar) yap.

### 4. "Zehirlemeyi İstemci 1 yerine İstemci 2'ye yap"
- **Dosya:** [fl_client.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_client.py#L325)
- **Değiştirilecek yer:** `effective_poison_rate = args.poison_rate if args.client_id == 1 else 0.0` satırında `1` yerine `2` yaz.
- **Çalıştır:** `scripts\run_federated.ps1 ... -PoisonClient 2 -PoisonRate 1.0 -OutputPrefix demo_c2 -Tls`

### 5. "Ters yönde zehirleme yap: Normal (`0`) kayıtları Saldırı (`1`) yap, FPR'ye ne oluyor görelim!"
- **Dosya:** [fl_client.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/fl_client.py#L109-L115) (`apply_label_flipping` içinde)
- **Değiştirilecek yer:**
  - `attack_indices = np.where(y_out.astype(np.int64) == 1)[0]` → `== 0` yap (Normal kayıtları seç)
  - `y_out[chosen] = 0.0` → `= 1.0` yap (Saldırı olarak değiştir)
- **Beklenen sonuç:** Model her şeye saldırı demeye eğilimli olur → **FPR (yanlış alarm) yükselir**!

### 6. "Şimdi İstemci 3'ün yetkisini iptal et ve gerçekten reddedildiğini canlı göster!"
- **Dosya:** `certs_and_keys/authorized_keys.txt`
- **Yapılacak:** Sonu `client3` ile biten satırı silip kaydet (veya başına `#` koy — `fl_auth.py` `#` satırlarını yok sayar!).
- **Çalıştır:** `scripts\run_federated.ps1 -Port 8086 -Rounds 1 -OutputPrefix demo_revoke -Tls` → Client 3 `StatusCode.UNAUTHENTICATED` ile reddedilir! *(Sonra `#` işaretini kaldırıp dosyayı eski haline getir!)*

### 7. "Non-IID oranlarını %10 / %30 / %70 / %90 yap"
- **Dosya:** [experiment_config.yaml](file:///c:/Users/asus/Desktop/fl-ids-security-project/config/experiment_config.yaml) (`non_iid_benign_ratios: [0.1, 0.3, 0.7, 0.9]`).
- **Çalıştır:** Önce `.\venv\Scripts\python.exe src\data_prep.py` (yeni tabloyu ekrana basar!), sonra `run_federated.ps1 ... -DataMode non-iid -OutputPrefix demo_noniid -Tls`.

### 8. "Medyan yerine ortalama veya kırpılmış ortalama (Trimmed Mean) nasıl değiştirilir?"
- **Dosya:** [defenses.py](file:///c:/Users/asus/Desktop/fl-ids-security-project/src/defenses.py#L34-L42) (`aggregate_coordinate_wise_median`)
- **Mantık:** `layer_stack` şekli `(4, katman_boyutu)`'dur. `np.median(layer_stack, axis=0)` 4 istemcinin medyanını alır (en küçük ve en büyük değeri atıp ortadaki 2'nin ortalamasını almakla 4 istemcide matematiksel olarak birebir aynıdır — yani 4 istemcide `beta=1` Trimmed Mean = Coordinate-wise Median!).

---

## BÖLÜM 6 — Hocanın Sorabileceği 15 Kritik Soru ve Hazır Kısa Cevapları

1. **Simülasyon mu yaptınız, gerçek ağ mı?**
   > Hayır, simülasyon API'si kullanmadık. `flwr.server.start_server` / `grpc.server` ve `flwr.client.start_client` ile 1 sunucu + 4 ayrı işletim sistemi süreci (`PID`) gerçek `127.0.0.1:8080` TCP/gRPC soketleri üzerinden haberleşiyor; Wireshark yakalamalarında 4 ayrı istemci portu görülüyor.
2. **Ham veri sunucuya gidiyor mu?**
   > Kesinlikle hayır. İstemciler yalnızca kendi 10.000 kayıtlık `.npz` dosyasını okur, yerel eğitim yapar ve sunucuya yalnızca **4.673 adet float32 model ağırlığını (~18,7 KB)** gönderir.
3. **`val` ve `test` nerede duruyor?**
   > Yalnızca koordinatör sunucuda (`fl_server.py`). İstemcilere hiç dağıtılmaz ve eğitimde kullanılmaz. Bu varsayımı tehdit modelimizde açıkça belirttik.
4. **Ölçeklemeyi neden tüm 50.000 kayıttan yapmadınız?**
   > Test verisinin istatistikleri eğitime karışırsa **veri sızıntısı (data leakage)** olur. Bu yüzden `mean` ve `scale` yalnızca 40.000'lik `train.csv`'den hesaplandı.
5. **Gerçek dünyada ham veriyi toplamadan bu `mean` ve `scale` nasıl hesaplanırdı?**
   > Her istemci ham veri yerine yalnızca kendi toplamını ($\sum x$), kareler toplamını ($\sum x^2$) ve kayıt sayısını ($n_k$) (tercihen Secure Aggregation ile) gönderir; sunucu tam küresel ortalama ve standart sapmayı buradan hesaplar. Ancak seyrek özelliklerde (`Telnet`, `SMTP`, `IRC`) özellik çıkarımı ve ölçekleme zehirlemesi riski doğar.
6. **E2 şifresiz trafikte okunabilir metin yoksa neden güvensiz diyoruz?**
   > Flower gRPC'yi **HTTP/2 ikili çerçeveleri + Protobuf** ile taşır; bu şifreleme değil ikili kodlamadır. Wireshark'ta `Decode As → HTTP2` deyince **184 HTTP/2 ve 84 gRPC/Protobuf** çerçevesi anahtarsız çözümleniyor. E3'te ise `Decode As → TLS` ile **TLS 1.3 el sıkışması + 233 AEAD şifreli kayıt** görülüyor.
7. **Sertifika doğrulamasını kapattınız mı (`insecure=True` / `verify=False`)?**
   > Hayır, TLS modunda asla kapatılmadı! `grpc.ssl_channel_credentials(root_certificates=ca.crt)` ve `insecure=False` zorunlu. Sahte CA'lı sunucu sertifikasının `CERTIFICATE_VERIFY_FAILED` ile reddedildiğini `tls_invalid_cert.log` ile kanıtladık.
8. **İstemci kimlik doğrulamasını nasıl yaptınız?**
   > Her istemciye benzersiz **ECDSA P-384 (`SECP384R1`)** anahtar çifti ürettik (`generate_certs.py`). Yalnızca 4 yetkili açık anahtar `authorized_keys.txt`'ye yazıldı. İstemci her bağlantıda `timestamp|nonce|public_key` bilgisini özel anahtarıyla imzalıyor; sunucudaki `ServerAuthInterceptor` zaman penceresi, nonce tekilliği, liste üyeliği ve ECDSA imzasını doğrulamazsa `UNAUTHENTICATED` dönüyor.
9. **TLS ve İstemci Auth ne kadar ek ağ/süre yükü getirdi?**
   > `tshark` ile ölçtük: 10 tur × 4 istemci toplam trafiği E2'de **1,60 MB**, E3 TLS+Auth'ta **1,62 MB** — yalnızca **`~+24 KB` (`+%1,5`)** ek ağ yükü; model başarımında **0 kayıp**!
10. **Yetkili bir istemci (İstemci 1) neden zehirleme yapabildi?**
    > TLS ve kimlik doğrulama yalnızca hattı ve anahtar sahipliğini doğrular; yetkili bir kurumun içindeki verinin dürüstlüğünü bilemez. Bu yüzden uygulama katmanında **E6 Medyan** savunması şarttır.
11. **Coordinate-wise Median temiz veride başarı kaybı yaptı mı?**
    > Hayır! `E6-0%` (3 tohum) ile ölçtük: `F1 = 0.9901 ± 0.0002` (E3 FedAvg `0.9902 ± 0.0002`, fark tohum standart sapması içinde), `Attack Recall = 0.9816` (sıfır kayıp), süre `9.48 s` (sıfır ek maliyet).
12. **Coordinate-wise Median ne zaman kırılır (sınırları neler)?**
    > (1) Kötü niyetli istemci sayısı yarıya ulaşınca ($f \ge n/2$, yani 4 istemcide 2 veya daha fazla saldırgan), (2) aşırı Non-IID'de tek bir dürüst istemcide görülen nadir saldırı türlerini (<%0,1 Web/Brute Force) aykırı sanıp bastırabilir, (3) koordinat bazlı olduğu için düşük genlikli gizli arka kapı (backdoor) saldırılarında norm kırpma / Multi-Krum ile desteklenmelidir.
13. **Veri setindeki özelliklerde dikkat çeken bir durum var mı?**
    > `IPv` ile `LLC` ve `AVG` ile `Tot size` sütunları aynı değerleri taşıyor (karşılaştırılabilirlik için 39'u da korundu). `Telnet`, `SMTP`, `IRC` çok seyrek olduğu için ölçekleme sonrası büyük z-skor değerleri görülmesi normaldir.
14. **Özel anahtarlar ve veri seti teslim paketinde / GitHub'da var mı?**
    > Kesinlikle hayır! `.gitignore` ile `certs_and_keys/`, `data/`, `*.key`, `*.pem`, `*.crt` tamamen dışlandı; `check_submission.py` hem SHA-256 bütünlüğünü hem 0 sızıntı olduğunu doğruladı.
15. **OpenBLAS / `OMP_NUM_THREADS=1` ayarı neden var?**
    > Aynı makinede 5 PyTorch/NumPy süreci eşzamanlı başladığında OpenBLAS çoklu iş parçacığı bellek havuzları Windows sanal belleğini doldurabiliyordu; `OPENBLAS_NUM_THREADS=1` ve gereksiz `pandas`/`sklearn` içe aktarımlarını temizleyerek hem bellek taşmasını önledik hem eğitimi ~10 saniyeye hızlandırdık.

---

## BÖLÜM 7 — Savunma Günü 4 Komutluk Canlı Demo Kartı

IDE'de **Terminal → New Terminal** açıp (konum: `C:\Users\asus\Desktop\fl-ids-security-project`) sırayla kopyala-yapıştır:

```powershell
# 1) Tüm 3 Zorunlu Güvenlik Testi (Yanlış sertifika + 4 pozitif + 3 negatif auth — ~40 sn)
.\venv\Scripts\python.exe scripts\run_security_tests.py

# 2) E5: %100 Zehirleme + Savunmasız FedAvg (~10 sn) — Attack Recall 0.9808'e düşer
powershell -ExecutionPolicy Bypass -File scripts\run_federated.ps1 -Port 8091 -Rounds 10 -Seed 42 -DataMode iid -Strategy fedavg -PoisonClient 1 -PoisonRate 1.0 -OutputPrefix demo_e5 -Tls

# 3) E6: %100 Zehirleme + Coordinate-wise Median Savunma (~10 sn) — Attack Recall 0.9816'ya döner + c1 L2 uzaklığı ~8x!
powershell -ExecutionPolicy Bypass -File scripts\run_federated.ps1 -Port 8092 -Rounds 10 -Seed 42 -DataMode iid -Strategy median -PoisonClient 1 -PoisonRate 1.0 -OutputPrefix demo_e6 -Tls

# 4) Toplu Özet Tablosu ve Teslim Hijyeni Kontrolü
Import-Csv results\summary_metrics.csv | Format-Table experiment_code, accuracy_fmt, attack_recall_fmt, f1_fmt, fpr_fmt, total_time_sec_fmt -AutoSize
.\venv\Scripts\python.exe scripts\check_submission.py
```

> [!TIP]
> Demo bittikten sonra oluşturduğun geçici `demo_*` dosyalarını şu tek satırla temizleyebilirsin:
> `Remove-Item -Force -ErrorAction SilentlyContinue results\demo_*, evidence\logs\demo_*`
