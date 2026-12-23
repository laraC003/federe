param(
    [string]$ServerHost = "127.0.0.1",
    [int]$Port = 8080,
    [int]$Rounds = 10,
    [int]$Seed = 42,
    [ValidateSet("iid", "non-iid", "non_iid")]
    [string]$DataMode = "iid",
    [string]$Strategy = "fedavg",
    [string]$OutputPrefix = "e2_iid_unencrypted",
    [int]$LocalEpochs = 1,
    [int]$NumClients = 4,
    [int]$PoisonClient = 1,
    [string]$PoisonClients = "",
    [double]$PoisonRate = 0.0,
    [string]$CertsDir = "",
    [switch]$Tls
)

$ErrorActionPreference = "Stop"

# Limit BLAS/OMP thread pools per process to keep memory footprint low across 5 concurrent processes
$env:OPENBLAS_NUM_THREADS = "1"
$env:OMP_NUM_THREADS = "1"
$env:MKL_NUM_THREADS = "1"
$env:NUMEXPR_NUM_THREADS = "1"

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $ProjectRoot "venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Virtual environment Python not found at $PythonExe"
}

$ResultsDir = Join-Path $ProjectRoot "results"
$LogsDir = Join-Path $ProjectRoot "evidence\logs"
New-Item -ItemType Directory -Force -Path $ResultsDir, $LogsDir | Out-Null

$ServerOutLog = Join-Path $ResultsDir "${OutputPrefix}_server.log"
$ServerErrLog = Join-Path $LogsDir "${OutputPrefix}_server.err.log"
$EvidenceServerLog = Join-Path $LogsDir "${OutputPrefix}_server.log"

$ServerArgs = @(
    "-u", (Join-Path $ProjectRoot "src\fl_server.py"),
    "--host", $ServerHost,
    "--port", "$Port",
    "--rounds", "$Rounds",
    "--seed", "$Seed",
    "--strategy", $Strategy,
    "--output-prefix", $OutputPrefix,
    "--num-clients", "$NumClients"
)
if ($Tls) {
    $ServerArgs += "--tls"
    if ($CertsDir -ne "") {
        $ServerArgs += @("--certs-dir", $CertsDir)
    }
}

$ServerAddress = "${ServerHost}:${Port}"
$AllProcs = New-Object System.Collections.ArrayList

if ($PoisonClients.Trim() -ne "") {
    $TargetPoisonClients = @(
        $PoisonClients.Split(@(',', ' ', ';'), [System.StringSplitOptions]::RemoveEmptyEntries) |
        ForEach-Object { [int]$_ }
    )
} else {
    $TargetPoisonClients = @($PoisonClient)
}
$PoisonClientsDisplay = ($TargetPoisonClients -join ",")

Write-Host "=== Launching Flower FL Experiment: $OutputPrefix ==="
Write-Host "Python       : $PythonExe"
Write-Host "Server       : $ServerAddress (rounds=$Rounds, seed=$Seed, strategy=$Strategy, tls=$($Tls.IsPresent))"
Write-Host "Clients      : $NumClients (data_mode=$DataMode, local_epochs=$LocalEpochs, poison_clients=[$PoisonClientsDisplay], poison_rate=$PoisonRate)"

try {
    # 1. Start Coordinator Server as independent process
    $ServerProc = Start-Process -FilePath $PythonExe `
        -ArgumentList $ServerArgs `
        -WorkingDirectory $ProjectRoot `
        -NoNewWindow `
        -PassThru `
        -RedirectStandardOutput $ServerOutLog `
        -RedirectStandardError $ServerErrLog
    # Access Handle immediately so .NET caches ExitCode on Windows PowerShell 5.1
    $null = $ServerProc.Handle
    [void]$AllProcs.Add($ServerProc)
    Write-Host "[Launcher] Started Server PID=$($ServerProc.Id)"

    # Wait until the gRPC server starts listening on ServerHost:Port
    $Ready = $false
    $Deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $Deadline) {
        if ($ServerProc.HasExited) {
            throw "Server process exited early with code $($ServerProc.ExitCode). Check $ServerErrLog"
        }
        try {
            $Tcp = New-Object System.Net.Sockets.TcpClient
            $Async = $Tcp.BeginConnect($ServerHost, $Port, $null, $null)
            if ($Async.AsyncWaitHandle.WaitOne(250, $false)) {
                $Tcp.EndConnect($Async)
                $Tcp.Close()
                $Ready = $true
                break
            }
            $Tcp.Close()
        } catch {
            # Server not ready yet
        }
        Start-Sleep -Milliseconds 300
    }

    if (-not $Ready) {
        throw "Timed out waiting for Flower server to listen on $ServerAddress"
    }
    Write-Host "[Launcher] Server listening on $ServerAddress. Starting $NumClients client processes..."

    # 2. Start 4 Independent Client Processes
    $ClientProcs = @()
    for ($cid = 1; $cid -le $NumClients; $cid++) {
        $ClientPoison = 0.0
        if (($PoisonRate -gt 0.0) -and ($TargetPoisonClients -contains $cid)) {
            $ClientPoison = $PoisonRate
        }

        $ClientOutLog = Join-Path $LogsDir "${OutputPrefix}_client${cid}.log"
        $ClientErrLog = Join-Path $LogsDir "${OutputPrefix}_client${cid}.err.log"

        $ClientArgs = @(
            "-u", (Join-Path $ProjectRoot "src\fl_client.py"),
            "--client-id", "$cid",
            "--data-mode", $DataMode,
            "--seed", "$Seed",
            "--server-address", $ServerAddress,
            "--local-epochs", "$LocalEpochs",
            "--poison-rate", "$ClientPoison"
        )
        if ($Tls) {
            $ClientArgs += "--tls"
            if ($CertsDir -ne "") {
                $ClientArgs += @("--certs-dir", $CertsDir)
            }
        }

        $Proc = Start-Process -FilePath $PythonExe `
            -ArgumentList $ClientArgs `
            -WorkingDirectory $ProjectRoot `
            -NoNewWindow `
            -PassThru `
            -RedirectStandardOutput $ClientOutLog `
            -RedirectStandardError $ClientErrLog
        $null = $Proc.Handle
        [void]$AllProcs.Add($Proc)
        $ClientProcs += [PSCustomObject]@{ Id = $cid; Process = $Proc; OutLog = $ClientOutLog; ErrLog = $ClientErrLog }
        Write-Host "[Launcher] Started Client $cid PID=$($Proc.Id) (poison_rate=$ClientPoison)"
        Start-Sleep -Milliseconds 250
    }

    # 3. Monitor server and clients; fail fast if any client crashes before server finishes
    while (-not $ServerProc.HasExited) {
        foreach ($c in $ClientProcs) {
            if ($c.Process.HasExited -and $c.Process.ExitCode -ne 0) {
                throw "Client $($c.Id) crashed early with ExitCode=$($c.Process.ExitCode). Check $($c.ErrLog)"
            }
        }
        Start-Sleep -Milliseconds 300
    }
    foreach ($c in $ClientProcs) {
        $c.Process.WaitForExit()
    }

    # Copy server log into evidence/logs as well
    if (Test-Path $ServerOutLog) {
        Copy-Item -Path $ServerOutLog -Destination $EvidenceServerLog -Force
    }

    $Failed = $false
    Write-Host ""
    Write-Host "=== Process Exit Codes ==="
    Write-Host ("Server    PID={0} ExitCode={1}" -f $ServerProc.Id, $ServerProc.ExitCode)
    if ($ServerProc.ExitCode -ne 0) { $Failed = $true }
    foreach ($c in $ClientProcs) {
        Write-Host ("Client {0}  PID={1} ExitCode={2}" -f $c.Id, $c.Process.Id, $c.Process.ExitCode)
        if ($c.Process.ExitCode -ne 0) { $Failed = $true }
    }

    Write-Host ""
    Write-Host "=== Server Log ($ServerOutLog) ==="
    if (Test-Path $ServerOutLog) {
        Get-Content -Path $ServerOutLog
    }

    if ($Failed) {
        Write-Host ""
        Write-Host "=== Server Stderr ($ServerErrLog) ==="
        if (Test-Path $ServerErrLog) {
            Get-Content -Path $ServerErrLog
        }
        exit 1
    }

    Write-Host ""
    Write-Host "[Launcher] Experiment $OutputPrefix completed successfully."
}
finally {
    foreach ($p in $AllProcs) {
        if ($null -ne $p -and -not $p.HasExited) {
            try { $p.Kill() } catch {}
        }
    }
}
