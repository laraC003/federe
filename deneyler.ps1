param(
    [Parameter(Position = 0)]
    [string]$Komut = ""
)

# ==============================================================================
# SAVUNMA KISAYOL KOMUTLARI (İSTEDİĞİNİZ GİBİ DÜZENLEYEBİLİRSİNİZ)
# ==============================================================================
# KULLANIM 1 (En Pratik - Kısayolları Terminale Yükler):
#   . .\deneyler.ps1
#   Sonrasında sadece şunları yazıp Enter'a basın:
#     wireshark_canli   -> Wireshark'ı Port 8080 canlı dinlemede açar
#     deney_hazirlik    -> Veri doğrulama + Sertifika/Anahtar üretimi
#     deney_E1          -> E1 Merkezi Eğitim
#     deney_E2          -> E2 Şifresiz Federe Öğrenme (Port 8080)
#     deney_E3          -> E3 TLS 1.3 + ECDSA Auth Federe Öğrenme (Port 8080)
#     deney_guvenlik    -> Zorunlu 3 Güvenlik Testi (Otomatik)
#     deney_E4          -> E4 Non-IID Dengesiz Veri (Port 8080)
#     deney_E5          -> E5 Zehirleme Saldırısı - FedAvg (Port 8080)
#     deney_E6          -> E6 Zehirleme Savunması - Median (Port 8080)
#     saldiri_sunucu_sahte  -> Port 8080'de sahte sertifikalı sunucu açar
#     saldiri_istemci_test  -> Port 8080'deki sahte sunucuya bağlanmayı dener (Reddedilir)
#     saldiri_sunucu_gercek -> Port 8080'de gerçek TLS+Auth sunucu açar
#     saldiri_kayitsiz_c5   -> Port 8080'e kayıtsız 5. istemciyle sızmayı dener (Reddedilir)
#     saldiri_yanlis_anahtar-> Port 8080'e yanlış özel anahtarla sızmayı dener (Reddedilir)
#     pcap_E2           -> Kayıtlı E2 şifresiz PCAP dosyasını Wireshark'ta açar
#     pcap_E3           -> Kayıtlı E3 TLS 1.3 PCAP dosyasını Wireshark'ta açar
#
# KULLANIM 2 (Tek Satırda Doğrudan Çalıştırma):
#   .\deneyler.ps1 E1
#   powershell -ExecutionPolicy Bypass -File deneyler.ps1 E3
# ==============================================================================

# --- GENEL VARSAYILAN AYARLAR (Hoca "5 tur yap" veya "%60 zehirle" derse buradan değiştirin) ---
$VARSAYILAN_HOST        = "127.0.0.1"
$VARSAYILAN_PORT        = 8080
$VARSAYILAN_TUR         = 10
$VARSAYILAN_SEED        = 42
$VARSAYILAN_LOCAL_EPOCH        = 1
$VARSAYILAN_ZEHIR_ORANI        = 1.0     # 0.3 (%30), 0.6 (%60) veya 1.0 (%100) yapabilirsiniz
$VARSAYILAN_ZEHIRLI_ISTEMCILER = @(1)    # Örn: @(3) tek istemci veya @(1, 2) çoklu istemci zehirler

$PROJE_DIZINI  = $PSScriptRoot
$PYTHON_YOLU   = Join-Path $PROJE_DIZINI "venv\Scripts\python.exe"
$FL_BETIK_YOLU = Join-Path $PROJE_DIZINI "scripts\run_federated.ps1"
$WIRESHARK_EXE = "C:\Program Files\Wireshark\Wireshark.exe"

# ------------------------------------------------------------------------------
# 0) WIRESHARK KISAYOLLARI
# ------------------------------------------------------------------------------
function wireshark_canli {
    param([int]$Port = $VARSAYILAN_PORT)
    Write-Host "[Kısayol] Wireshark canlı yakalama başlatılıyor (Port $Port)..." -ForegroundColor Cyan
    Start-Process $WIRESHARK_EXE -ArgumentList `
        '-i', '\Device\NPF_Loopback', `
        '-k', `
        '-d', "tcp.port==$Port,http2", `
        '-Y', "tcp.port == $Port && tcp.len > 0"
}

function pcap_E2 {
    $Pcap = Join-Path $PROJE_DIZINI "evidence\pcaps\e2_unencrypted.pcapng"
    Start-Process $WIRESHARK_EXE -ArgumentList '-r', $Pcap, '-d', 'tcp.port==8080,http2', '-Y', 'tcp.port == 8080 && tcp.len > 0'
}

function pcap_E3 {
    $Pcap = Join-Path $PROJE_DIZINI "evidence\pcaps\e3_tls_encrypted.pcapng.lz4"
    Start-Process $WIRESHARK_EXE -ArgumentList '-r', $Pcap, '-d', 'tcp.port==8080,tls', '-Y', 'tcp.port == 8080 && tcp.len > 0'
}

# ------------------------------------------------------------------------------
# 1) VERİ HAZIRLIĞI VE SERTİFİKA ÜRETİMİ
# ------------------------------------------------------------------------------
function deney_hazirlik {
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/data_prep.py
        & $PYTHON_YOLU scripts/generate_certs.py
    } finally { Pop-Location }
}

# ------------------------------------------------------------------------------
# 2) DENEY E1 — MERKEZİ EĞİTİM
# ------------------------------------------------------------------------------
function deney_E1 {
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/centralized_train.py
    } finally { Pop-Location }
}

# ------------------------------------------------------------------------------
# 3) DENEY E2 — ŞİFRESİZ FEDERE ÖĞRENME (IID, FedAvg, TLS Yok)
# ------------------------------------------------------------------------------
function deney_E2 {
    param(
        [int]$Port = $VARSAYILAN_PORT,
        [int]$Rounds = $VARSAYILAN_TUR,
        [int]$Seed = $VARSAYILAN_SEED
    )
    & powershell -ExecutionPolicy Bypass -File $FL_BETIK_YOLU `
        -ServerHost $VARSAYILAN_HOST `
        -Port $Port `
        -Rounds $Rounds `
        -Seed $Seed `
        -LocalEpochs $VARSAYILAN_LOCAL_EPOCH `
        -DataMode iid `
        -Strategy fedavg `
        -OutputPrefix e2_iid_unencrypted
}

# ------------------------------------------------------------------------------
# 4) DENEY E3 — TLS 1.3 + ECDSA KİMLİK DOĞRULAMALI FEDERE ÖĞRENME (IID, FedAvg)
# ------------------------------------------------------------------------------
function deney_E3 {
    param(
        [int]$Port = $VARSAYILAN_PORT,
        [int]$Rounds = $VARSAYILAN_TUR,
        [int]$Seed = $VARSAYILAN_SEED
    )
    & powershell -ExecutionPolicy Bypass -File $FL_BETIK_YOLU `
        -ServerHost $VARSAYILAN_HOST `
        -Port $Port `
        -Rounds $Rounds `
        -Seed $Seed `
        -LocalEpochs $VARSAYILAN_LOCAL_EPOCH `
        -DataMode iid `
        -Strategy fedavg `
        -Tls `
        -OutputPrefix "e3_iid_tls_fedavg_seed${Seed}"
}

# ------------------------------------------------------------------------------
# 5) GÜVENLİK VE SALDIRI TESTLERİ (Otomatik + Port 8080 Tekil Canlı Testler)
# ------------------------------------------------------------------------------
function deney_guvenlik {
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU scripts/run_security_tests.py
    } finally { Pop-Location }
}

# 5A) Sahte Sertifikalı Sunucu Testi (1. Terminalde saldiri_sunucu_sahte, 2. Terminalde saldiri_istemci_test)
function saldiri_sunucu_sahte {
    param([int]$Port = $VARSAYILAN_PORT)
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/fl_server.py --host $VARSAYILAN_HOST --port $Port --rounds 1 --num-clients 1 --tls `
            --ca-cert certs_and_keys/untrusted_ca.crt `
            --server-cert certs_and_keys/untrusted_server.crt `
            --server-key certs_and_keys/untrusted_server.key
    } finally { Pop-Location }
}

function saldiri_istemci_test {
    param([int]$Port = $VARSAYILAN_PORT)
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/fl_client.py --client-id 1 --server-address "${VARSAYILAN_HOST}:${Port}" --tls --max-retries 0
    } finally { Pop-Location }
}

# 5B) Yetkisiz İstemci Testi (1. Terminalde saldiri_sunucu_gercek, 2. Terminalde saldiri_kayitsiz_c5 veya saldiri_yanlis_anahtar)
function saldiri_sunucu_gercek {
    param([int]$Port = $VARSAYILAN_PORT)
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/fl_server.py --host $VARSAYILAN_HOST --port $Port --rounds 1 --num-clients 4 --tls
    } finally { Pop-Location }
}

function saldiri_kayitsiz_c5 {
    param([int]$Port = $VARSAYILAN_PORT)
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/fl_client.py --client-id 5 --server-address "${VARSAYILAN_HOST}:${Port}" --tls `
            --client-key certs_and_keys/client5_unregistered.key --max-retries 0
    } finally { Pop-Location }
}

function saldiri_yanlis_anahtar {
    param([int]$Port = $VARSAYILAN_PORT)
    Push-Location $PROJE_DIZINI
    try {
        & $PYTHON_YOLU src/fl_client.py --client-id 1 --server-address "${VARSAYILAN_HOST}:${Port}" --tls `
            --client-key certs_and_keys/client5_unregistered.key --client-pub certs_and_keys/client1.pub --max-retries 0
    } finally { Pop-Location }
}

# ------------------------------------------------------------------------------
# 6) DENEY E4 — NON-IID DENGESİZ VERİ DAĞILIMI (TLS 1.3 + Auth, FedAvg)
# ------------------------------------------------------------------------------
function deney_E4 {
    param(
        [int]$Port = $VARSAYILAN_PORT,
        [int]$Rounds = $VARSAYILAN_TUR,
        [int]$Seed = $VARSAYILAN_SEED
    )
    & powershell -ExecutionPolicy Bypass -File $FL_BETIK_YOLU `
        -ServerHost $VARSAYILAN_HOST `
        -Port $Port `
        -Rounds $Rounds `
        -Seed $Seed `
        -LocalEpochs $VARSAYILAN_LOCAL_EPOCH `
        -DataMode non-iid `
        -Strategy fedavg `
        -Tls `
        -OutputPrefix "e4_non_iid_tls_fedavg_seed${Seed}"
}

# ------------------------------------------------------------------------------
# 7) DENEY E5 — ETİKET ZEHİRLEME SALDIRISI (FedAvg - Savunmasız)
# ------------------------------------------------------------------------------
function deney_E5 {
    param(
        [int[]]$PoisonClients = $VARSAYILAN_ZEHIRLI_ISTEMCILER,
        [double]$PoisonRate = $VARSAYILAN_ZEHIR_ORANI,
        [ValidateSet("iid", "non-iid", "non_iid")]
        [string]$DataMode = "iid",
        [int]$Port = $VARSAYILAN_PORT,
        [int]$Rounds = $VARSAYILAN_TUR,
        [int]$Seed = $VARSAYILAN_SEED
    )
    $Pct = [int]([math]::Round($PoisonRate * 100))
    $ClientsCsv = ($PoisonClients -join ",")
    $ClientsTag = "c" + ($PoisonClients -join "_")
    $Prefix = if (($ClientsCsv -eq "1") -and ($DataMode -eq "iid")) {
        "e5_iid_poison${Pct}_fedavg_seed${Seed}"
    } else {
        "e5_${DataMode}_${ClientsTag}_poison${Pct}_fedavg_seed${Seed}"
    }
    & powershell -ExecutionPolicy Bypass -File $FL_BETIK_YOLU `
        -ServerHost $VARSAYILAN_HOST `
        -Port $Port `
        -Rounds $Rounds `
        -Seed $Seed `
        -LocalEpochs $VARSAYILAN_LOCAL_EPOCH `
        -DataMode $DataMode `
        -Strategy fedavg `
        -PoisonClients $ClientsCsv `
        -PoisonRate $PoisonRate `
        -Tls `
        -OutputPrefix $Prefix
}

# ------------------------------------------------------------------------------
# 8) DENEY E6 — COORDINATE-WISE MEDIAN SAVUNMASI (Zehirleme Saldırısı Altında)
# ------------------------------------------------------------------------------
function deney_E6 {
    param(
        [int[]]$PoisonClients = $VARSAYILAN_ZEHIRLI_ISTEMCILER,
        [double]$PoisonRate = $VARSAYILAN_ZEHIR_ORANI,
        [ValidateSet("iid", "non-iid", "non_iid")]
        [string]$DataMode = "iid",
        [int]$Port = $VARSAYILAN_PORT,
        [int]$Rounds = $VARSAYILAN_TUR,
        [int]$Seed = $VARSAYILAN_SEED
    )
    $Pct = [int]([math]::Round($PoisonRate * 100))
    $ClientsCsv = ($PoisonClients -join ",")
    $ClientsTag = "c" + ($PoisonClients -join "_")
    $Prefix = if (($ClientsCsv -eq "1") -and ($DataMode -eq "iid")) {
        "e6_iid_poison${Pct}_median_seed${Seed}"
    } else {
        "e6_${DataMode}_${ClientsTag}_poison${Pct}_median_seed${Seed}"
    }
    & powershell -ExecutionPolicy Bypass -File $FL_BETIK_YOLU `
        -ServerHost $VARSAYILAN_HOST `
        -Port $Port `
        -Rounds $Rounds `
        -Seed $Seed `
        -LocalEpochs $VARSAYILAN_LOCAL_EPOCH `
        -DataMode $DataMode `
        -Strategy median `
        -PoisonClients $ClientsCsv `
        -PoisonRate $PoisonRate `
        -Tls `
        -OutputPrefix $Prefix
}

# ------------------------------------------------------------------------------
# 9) YARDIM MENÜSÜ
# ------------------------------------------------------------------------------
function deney_menu {
    Write-Host ""
    Write-Host "=== FL-IDS SAVUNMA KISAYOLLARI (Port=$VARSAYILAN_PORT, Rounds=$VARSAYILAN_TUR, Seed=$VARSAYILAN_SEED) ===" -ForegroundColor Green
    Write-Host "  wireshark_canli        : Wireshark Port 8080 canlı yakalamayı açar"
    Write-Host "  pcap_E2 / pcap_E3      : Hazır E2 (şifresiz) veya E3 (TLS 1.3) PCAP'i açar"
    Write-Host "  deney_hazirlik         : Veri SHA-256 doğrulama + Sertifika üretimi"
    Write-Host "  deney_E1               : E1 Merkezi Eğitim"
    Write-Host "  deney_E2               : E2 Şifresiz Federe Öğrenme"
    Write-Host "  deney_E3               : E3 TLS 1.3 + ECDSA Auth Federe Öğrenme"
    Write-Host "  deney_guvenlik         : Zorunlu 3 Güvenlik Testi (Otomatik)"
    Write-Host "  saldiri_sunucu_sahte   : [1. Terminal] Port 8080 sahte sertifikalı sunucu"
    Write-Host "  saldiri_istemci_test   : [2. Terminal] Sahte sunucuya bağlanma testi (RED)"
    Write-Host "  saldiri_sunucu_gercek  : [1. Terminal] Port 8080 gerçek güvenli sunucu"
    Write-Host "  saldiri_kayitsiz_c5    : [2. Terminal] Kayıtsız 5. istemci testi (RED)"
    Write-Host "  saldiri_yanlis_anahtar : [2. Terminal] Yanlış özel anahtar testi (RED)"
    Write-Host "  deney_E4               : E4 Non-IID Dengesiz Veri Dağılımı"
    Write-Host "  deney_E5               : E5 Zehirleme (FedAvg) [ör: deney_E5 -PoisonClients 3 veya -PoisonClients 1,2]"
    Write-Host "  deney_E6               : E6 Savunma (Median)   [ör: deney_E6 -PoisonClients 3 veya -PoisonClients 1,2]"
    Write-Host ""
}

# Doğrudan ".\deneyler.ps1 E1" veya "powershell -File deneyler.ps1 deney_E1" şeklinde çağrılırsa çalıştır:
if ($Komut -ne "") {
    $Temiz = $Komut.Trim()
    if (Get-Command $Temiz -CommandType Function -ErrorAction SilentlyContinue) {
        & $Temiz
    } elseif (Get-Command "deney_$Temiz" -CommandType Function -ErrorAction SilentlyContinue) {
        & "deney_$Temiz"
    } else {
        Write-Host "Bilinmeyen komut: '$Komut'" -ForegroundColor Red
        deney_menu
        exit 1
    }
} else {
    deney_menu
}
