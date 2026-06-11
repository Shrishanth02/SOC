# Spectranox — production zip builder for Hostinger Business deployment
# Usage:  .\deploy\build-zip.ps1
# Output: spectranox-deploy.zip in project root

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$zipName = "spectranox-deploy.zip"
$zipPath = Join-Path $root $zipName

if (Test-Path $zipPath) {
    Remove-Item $zipPath -Force
    Write-Host "Removed old $zipName" -ForegroundColor Yellow
}

# Files / directories to EXCLUDE from the deployment zip
$exclude = @(
    '.git', '.github', '.idea', '.vscode', '.claude', '.DS_Store', 'Thumbs.db',
    'node_modules', 'vendor/bin', 'tests', '__pycache__',
    'storage/logs/*.log', 'storage/sessions/*', 'storage/cache/*', 'storage/exports/*',
    'preview',               # local-only dashboard mockup
    '.env', '.env.local',    # never ship secrets
    'spectranox-deploy.zip', # don't recursively include ourselves
    '*.swp', '*.tmp', '*.bak'
)

Write-Host "Staging files for packaging..." -ForegroundColor Cyan

# Build temp staging directory
$staging = Join-Path $env:TEMP "spectranox-build-$(Get-Random)"
New-Item -ItemType Directory -Path $staging -Force | Out-Null

Get-ChildItem -Path $root -Force | Where-Object {
    $name = $_.Name
    $skip = $false
    foreach ($pattern in $exclude) {
        if ($name -like $pattern) { $skip = $true; break }
    }
    -not $skip
} | ForEach-Object {
    Copy-Item -Path $_.FullName -Destination $staging -Recurse -Force
}

# Clean nested excluded items
foreach ($pattern in $exclude) {
    Get-ChildItem -Path $staging -Recurse -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like $pattern } |
        ForEach-Object {
            try { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue } catch {}
        }
}

# Ensure storage subdirs exist but empty
@('storage/logs', 'storage/sessions', 'storage/cache', 'storage/exports', 'storage/evidence') | ForEach-Object {
    $p = Join-Path $staging $_
    if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    # Drop a .gitkeep so the empty dir survives the zip
    Set-Content -Path (Join-Path $p '.gitkeep') -Value '' -Encoding utf8
}

# Ship an empty .env.example if one isn't already in the staging dir
$envExample = Join-Path $staging '.env.example'
if (-not (Test-Path $envExample)) {
    @"
APP_NAME=Spectranox
APP_URL=https://your-soc-host
APP_ENV=production
APP_DEBUG=false

DB_HOST=localhost
DB_NAME=
DB_USER=
DB_PASS=

APP_KEY=
JWT_SECRET=

ANTHROPIC_API_KEY=

SESSION_DRIVER=file
CACHE_DRIVER=file
ENFORCE_HTTPS=true

WORKER_BUDGET_SECONDS=45
RETENTION_EVENTS=90
RETENTION_ALERTS=365
RETENTION_AUDIT=2555
"@ | Out-File -FilePath $envExample -Encoding utf8 -NoNewline
}

Write-Host "Compressing..." -ForegroundColor Cyan

Compress-Archive -Path (Join-Path $staging '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force

# Cleanup staging
Remove-Item -Path $staging -Recurse -Force -ErrorAction SilentlyContinue

$size = (Get-Item $zipPath).Length
$sizeMB = [math]::Round($size / 1MB, 2)

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Build complete" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Output : $zipPath" -ForegroundColor White
Write-Host "  Size   : $sizeMB MB" -ForegroundColor White
Write-Host ""
Write-Host "  Next steps:" -ForegroundColor Yellow
Write-Host "    1. Upload to Hostinger via SSH or File Manager"
Write-Host "    2. Extract into your soctool/ subdomain folder"
Write-Host "    3. Follow deploy\hostinger-business.md from Step 4 onward"
Write-Host ""
