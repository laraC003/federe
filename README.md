# TLS 1.3 ve İstemci Kimlik Doğrulamalı Flower FL-IDS (CICIoT2023)

Bu proje, **CICIoT2023** ortak örneklemi (`50.000` kayıt, `39` özellik) üzerinde **Flower `1.44.0`** (gerçek gRPC soketleri — simülasyon API'si kullanılmadan) ve **PyTorch** ile geliştirilmiş, **TLS 1.3 şifreleme**, **ECDSA P-384 istemci kimlik doğrulaması** ve **Coordinate-wise Median** zehirleme savunması içeren bir Federe Öğrenme Tabanlı Saldırı Tespit Sistemidir (FL-IDS).

---

## Proje Klasör Yapısı

```text
fl-ids-security-project/
├── config/
│   ├── experiment_config.yaml       # Sabit hiperparametreler ve deney ayarları
│   └── scaler_params.json           # Yalnızca train.csv'den üretilen z-skor parametreleri
├── src/
│   ├── model.py                     # PyTorch MLP (39->64->32->1), BCEWithLogitsLoss, Adam
│   ├── metrics.py                   # Accuracy, Precision, Attack Recall, F1, FPR, CM
│   ├── data_prep.py                 # SHA-256 doğrulama, ölçekleme, IID & Non-IID bölme
│   ├── centralized_train.py         # E1 merkezi eğitim ve değerlendirme
│   ├── fl_auth.py                   # TLS 1.3 + ECDSA P-384 gRPC interceptor ve canlı iptal
│   ├── defenses.py                  # Coordinate-wise Median (E6) stratejisi
│   ├── fl_server.py                 # Flower 1.44.0 koordinatör sunucu (FedAvg & Median)
│   └── fl_client.py                 # Bağımsız Flower istemci süreci (client_id=1 zehirleme)
├── scripts/
│   ├── generate_certs.py            # Yerel Kök CA, sunucu TLS sertifikası ve 5 ECDSA anahtarı
│   ├── generate_certs.sh            # Linux/WSL OpenSSL/Python sertifika üretim betiği
│   ├── run_federated.ps1            # Windows çoklu süreç FL başlatıcı (1 sunucu + 4 istemci)
│   ├── run_federated.sh             # Linux/WSL çoklu süreç FL başlatıcı
│   ├── run_security_tests.py        # Zorunlu 3 TLS + İstemci Auth güvenlik testi
│   ├── run_all_experiments.py       # E3–E6 deney matrisi (27 koşu, E6-0% dahil) + grafik/CSV üretimi
│   └── check_submission.py          # Teslim paketi hijyen ve SHA-256 doğrulama betiği
├── evidence/
│   ├── pcaps/                       # Wireshark kanıtları (E2 şifresiz vs E3 TLS 1.3)
│   └── logs/                        # tls_invalid_cert, auth_4_positive, auth_3_negative logları
├── results/                         # E1–E6 metrikleri, summary_metrics.csv ve rapor grafikleri
├── report/
│   ├── report.md                    # 6–10 sayfalık akademik rapor (Markdown)
│   └── report.html                  # Yazdırmaya / PDF'e hazır A4 rapor (HTML)
├── requirements.txt                 # Kilitli bağımlılıklar (flwr==1.44.0)
├── .gitignore                       # certs_and_keys/, data/, *.key, *.pem, *.crt hariç
└── README.md
```

> **Güvenlik ve Teslim Notu:** `certs_and_keys/` ve `data/` klasörleri `.gitignore` ile kesinlikle dışlanmıştır ve teslim paketinde yer almaz. Yeniden çalıştırma için aşağıdaki kurulum adımlarıyla yerelde tekrar üretilir.

---

## 1. Sıfırdan Kurulum (Windows PowerShell)

```powershell
# 1. Proje kök dizininde sanal ortam oluştur
python -m venv venv

# 2. Bağımlılıkları yalnızca venv içine kur (flwr==1.44.0 sabitlenmiştir)
.\venv\Scripts\pip.exe install -r requirements.txt
```

*(Linux/WSL için `python3 -m venv venv && ./venv/bin/pip install -r requirements.txt`.)*

---

## 2. Veri Hazırlığı

1. Dersin ortak veri paketi `FL_TLS_Ortak_Veri_v1.zip` dosyasını `data/raw/` içine yerleştirin.
2. SHA-256 doğrulama, ölçekleme (`config/scaler_params.json`) ve `seeds=[42, 43, 44]` için IID + Non-IID istemci bölümlerini üretmek üzere çalıştırın:

```powershell
.\venv\Scripts\python.exe src/data_prep.py
```

---

## 3. E1 Merkezi Taban Çizgisi

```powershell
.\venv\Scripts\python.exe src/centralized_train.py
```
Çıktılar: `results/e1_centralized_model.pt`, `results/e1_metrics.json`, `results/e1_metrics.csv`, `results/e1_confusion_matrix.png`, `results/e1_loss_curve.png`.

---

## 4. E2 Şifresiz Federe Öğrenme (İzole Laboratuvar)

```powershell
powershell -ExecutionPolicy Bypass -File scripts/run_federated.ps1 `
  -ServerHost 127.0.0.1 -Port 8080 -Rounds 10 -Seed 42 `
  -DataMode iid -Strategy fedavg -OutputPrefix e2_iid_unencrypted
```

---

## 5. Sertifika/Anahtar Üretimi ve Zorunlu TLS + Auth Güvenlik Testleri

```powershell
# Yerel Kök CA, SAN=localhost/127.0.0.1 sunucu sertifikası ve 4 yetkili + 1 kayıtsız ECDSA P-384 anahtarı üret
.\venv\Scripts\python.exe scripts/generate_certs.py

# Zorunlu güvenlik testlerini çalıştır (tls_invalid_cert.log, auth_4_positive.log, auth_3_negative.log)
.\venv\Scripts\python.exe scripts/run_security_tests.py
```

---

## 6. E3–E6 Tam Deney Matrisi (TLS 1.3 + İstemci Auth, `seeds=[42, 43, 44]`)

Tek seferde tüm 27 koşuyu (E3 IID temiz, E4 Non-IID temiz, E5 %30/%60/%100 zehirleme FedAvg, E6 %0/%30/%60/%100 Coordinate-wise Median) çalıştırır, `results/summary_metrics.csv` ve rapor grafiklerini üretir:

```powershell
.\venv\Scripts\python.exe scripts/run_all_experiments.py
```

Yalnızca mevcut sonuçlardan özet tabloyu ve grafikleri yeniden üretmek için:
```powershell
.\venv\Scripts\python.exe scripts/run_all_experiments.py --plots-only
```

---

## 7. Raporun PDF'e Dönüştürülmesi ve Teslim Paketi Kontrolü

- **PDF Oluşturma:** `report/report.html` dosyasını Chrome veya Edge ile açıp `Ctrl+P` → **PDF olarak kaydet** (Kağıt boyutu: `A4`, Arka plan grafikleri: `Açık`) seçin.
- **Teslim Hijyeni Kontrolü** (`certs_and_keys/` ve `data/` dışlaması + SHA-256 veri bütünlüğü):
  ```powershell
  .\venv\Scripts\python.exe scripts/check_submission.py
  ```
- **Temiz Teslim ZIP Arşivi Üretme** (`certs_and_keys/`, `data/`, `venv/` kesinlikle hariç):
  ```powershell
  .\venv\Scripts\python.exe scripts/check_submission.py --build-zip
  ```

---

## Atıf

> E. C. P. Neto, S. Dadkhah, R. Ferreira, A. Zohourian, R. Lu, A. A. Ghorbani, "CICIoT2023: A Real-Time Dataset and Benchmark for Large-Scale Attacks in IoT Environment," *Sensors*, 23(13):5941, 2023. doi:10.3390/s23135941
