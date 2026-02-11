param(
  [string]$RequirementsPath = "docs/PROJECT_REQUIREMENTS.md"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $RequirementsPath)) {
  Write-Error "No se encontro el archivo de requerimientos: $RequirementsPath"
}

$content = Get-Content -Path $RequirementsPath -Raw

$requiredHeadings = @(
  "## 1. Vision y objetivo",
  "## 2. Alcance del producto",
  "## 5. Arquitectura tecnica",
  "## 6. Requerimientos funcionales",
  "## 7. Requerimientos no funcionales",
  "## 8. Requerimientos de frontend (moderno, comodo, funcional)",
  "## 9. Requerimientos de testing automatizado",
  "## 10. Plan por iteraciones",
  "## 11. Definicion de Hecho (DoD)",
  "## 12. Riesgos y mitigaciones",
  "## 13. Entregables iniciales requeridos",
  "## 14. Protocolo operativo del MD (uso durante desarrollo)",
  "## 15. Matriz de cobertura ejecutable",
  "## 16. Flujo de desarrollo continuo (sin pausa hasta cubrir puntos)",
  "## 17. Criterio de cobertura total por iteracion"
)

$missing = @()
foreach ($heading in $requiredHeadings) {
  if ($content -notmatch [regex]::Escape($heading)) {
    $missing += $heading
  }
}

if ($missing.Count -gt 0) {
  Write-Error ("Faltan secciones obligatorias:`n - " + ($missing -join "`n - "))
}

$matrixHeading = "## 15. Matriz de cobertura ejecutable"
$matrixStart = $content.IndexOf($matrixHeading)
if ($matrixStart -lt 0) {
  Write-Error "No se encontro la matriz de cobertura."
}

$matrixContent = $content.Substring($matrixStart)

$expectedRequirementIds = @(
  "RF-001","RF-002","RF-003","RF-010","RF-011","RF-012","RF-013","RF-014",
  "RF-020","RF-021","RF-022","RF-030","RF-031","RF-032","RF-033","RF-040","RF-041",
  "RNF-001","RNF-002","RNF-003","RNF-010","RNF-011","RNF-020","RNF-021","RNF-022","RNF-023","RNF-024","RNF-025","RNF-026","RNF-030","RNF-031","RNF-032"
)

$missingIds = @()
foreach ($id in $expectedRequirementIds) {
  if ($matrixContent -notmatch ("\b" + [regex]::Escape($id) + "\b")) {
    $missingIds += $id
  }
}

if ($missingIds.Count -gt 0) {
  Write-Error ("Faltan IDs en la matriz de cobertura:`n - " + ($missingIds -join "`n - "))
}

$statusPattern = '^\|\s*`?(RF|RNF)-\d{3}`?\s*\|\s*[^|]+\|\s*`?(TODO|IN_PROGRESS|DONE|BLOCKED)`?\s*\|'
$invalidStatusRows = @()
$lines = $matrixContent -split "`r`n|`n|`r"
foreach ($line in $lines) {
  if ($line -match '^\|\s*`?(RF|RNF)-\d{3}`?\s*\|') {
    if ($line -notmatch $statusPattern) {
      $invalidStatusRows += $line
    }
  }
}

if ($invalidStatusRows.Count -gt 0) {
  Write-Error ("Filas de matriz con formato/estado invalido:`n - " + ($invalidStatusRows -join "`n - "))
}

Write-Host "[OK] Requerimientos validados: secciones obligatorias presentes."
Write-Host "[OK] Matriz de cobertura valida: IDs y estados correctos."
