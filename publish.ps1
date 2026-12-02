<#
.SYNOPSIS
  Construit AIShield.exe prêt à distribuer (aucune installation de .NET nécessaire sur le PC cible).

.EXAMPLE
  .\publish.ps1                 # dossier complet : publish\AIShield\AIShield.exe  (recommandé, le plus fiable)
  .\publish.ps1 -SingleFile     # un seul gros AIShield.exe (+ dossiers models et Assistant à côté)
#>
param([switch]$SingleFile)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Get-Process AIShield -ErrorAction SilentlyContinue | Stop-Process -Force

$out = Join-Path $PSScriptRoot "publish\AIShield"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }

$publishArgs = @(
    "publish", "src\Antivirus.UI\Antivirus.UI.csproj",
    "-c", "Release",
    "-r", "win-x64",
    "--self-contained", "true",
    "-o", $out
)
if ($SingleFile) {
    $publishArgs += "-p:PublishSingleFile=true"
    $publishArgs += "-p:IncludeNativeLibrariesForSelfExtract=true"
    $publishArgs += "-p:EnableCompressionInSingleFile=true"
}

dotnet @args
if ($LASTEXITCODE -ne 0) { throw "La publication a échoué." }

# Archive prête à envoyer (clé USB, mail, GitHub Releases)
$zip = Join-Path $PSScriptRoot "publish\AIShield-win-x64.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path "$out\*" -DestinationPath $zip

Write-Host ""
Write-Host "Application prête : $out\AIShield.exe" -ForegroundColor Green
Write-Host "Archive à distribuer : $zip" -ForegroundColor Green
if (-not (Test-Path "$out\models\mlnet_model.zip")) {
    Write-Host "Attention : aucun modèle d'IA copié (dossier models absent à la racine du dépôt). L'IA utilisera la formule de secours." -ForegroundColor Yellow
}
