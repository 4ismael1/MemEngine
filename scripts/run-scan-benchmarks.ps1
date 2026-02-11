$ErrorActionPreference = "Stop"

$manifest = "src-tauri/Cargo.toml"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$logDir = "logs"
$logPath = Join-Path $logDir "scan-benchmarks-$timestamp.log"

if (-not (Test-Path $logDir)) {
  New-Item -ItemType Directory -Path $logDir | Out-Null
}

function Invoke-Benchmark {
  param(
    [string]$Name
  )

  Write-Host "==> $Name"
  $command = "cargo test --manifest-path $manifest --release $Name -- --ignored --nocapture 2>&1"
  cmd /c $command | Tee-Object -FilePath $logPath -Append
  if ($LASTEXITCODE -ne 0) {
    throw "Benchmark failed: $Name"
  }
  Write-Host "[OK] $Name"
}

Write-Host "Running scan benchmarks..."
Write-Host "Log: $logPath"

Invoke-Benchmark -Name "benchmark_first_scan_report"
Invoke-Benchmark -Name "benchmark_next_scan_report"

Write-Host ""
Write-Host "Benchmarks completed successfully."
Write-Host "Results saved in: $logPath"
