$ErrorActionPreference = "Stop"

function Invoke-Step {
  param(
    [string]$Name,
    [scriptblock]$Action
  )

  Write-Host "==> $Name"
  & $Action
  Write-Host "[OK] $Name"
}

Invoke-Step -Name "Validacion de documento de requerimientos" -Action {
  powershell -ExecutionPolicy Bypass -File "scripts/validate-requirements.ps1"
}

if (Test-Path "frontend/package.json") {
  Invoke-Step -Name "Pruebas frontend (Vitest)" -Action {
    npm --prefix frontend run test
  }

  Invoke-Step -Name "Build frontend (typecheck + vite build)" -Action {
    npm --prefix frontend run build
  }
} else {
  Write-Host "[SKIP] frontend/package.json no existe; se omiten pruebas frontend."
}

if (Test-Path "src-tauri/Cargo.toml") {
  Invoke-Step -Name "Pruebas backend (cargo test)" -Action {
    cargo test --manifest-path src-tauri/Cargo.toml
  }

  Invoke-Step -Name "Lint backend (cargo clippy)" -Action {
    cargo clippy --manifest-path src-tauri/Cargo.toml -- -D warnings
  }

  if (Get-Command "cargo-audit" -ErrorAction SilentlyContinue) {
    Invoke-Step -Name "Security audit backend (cargo audit)" -Action {
      Push-Location "src-tauri"
      try {
        cargo audit
      } finally {
        Pop-Location
      }
    }
  } else {
    Write-Host "[SKIP] cargo-audit no esta instalado; se omite auditoria de dependencias."
  }
} else {
  Write-Host "[SKIP] src-tauri/Cargo.toml no existe; se omiten pruebas Rust."
}

Write-Host ""
Write-Host "Checks de iteracion completados."
