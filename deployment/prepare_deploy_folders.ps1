# Generates clean standalone folders for GitHub, Vercel (Frontend), and Render (Backend)
# Output lives in .\export-bundles\ (ignored by .gitignore so GitHub stays duplicate-free).

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$ExportRoot = Join-Path $Root "export-bundles"

if (Test-Path $ExportRoot) {
    Remove-Item -Recurse -Force $ExportRoot
}

$GitHubDir = Join-Path $ExportRoot "github-repo"
$VercelDir = Join-Path $ExportRoot "vercel-frontend"
$RenderDir = Join-Path $ExportRoot "render-backend"

New-Item -ItemType Directory -Force -Path $GitHubDir, $VercelDir, $RenderDir | Out-Null

# 1. github-repo: exact clean tracked files only (no secrets, no DBs, no node_modules, no .venv)
$tracked = git -C $Root ls-files
foreach ($rel in $tracked) {
    $src = Join-Path $Root $rel
    if (Test-Path $src -PathType Leaf) {
        $dst = Join-Path $GitHubDir $rel
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path $dstParent)) { New-Item -ItemType Directory -Force -Path $dstParent | Out-Null }
        Copy-Item -Force $src $dst
    }
}
# Include untracked new config files if not yet committed
foreach ($extra in @("vercel.json", "render.yaml", ".gitignore", "deployment/prepare_deploy_folders.ps1")) {
    $src = Join-Path $Root $extra
    if (Test-Path $src -PathType Leaf) {
        $dst = Join-Path $GitHubDir $extra
        $dstParent = Split-Path -Parent $dst
        if (-not (Test-Path $dstParent)) { New-Item -ItemType Directory -Force -Path $dstParent | Out-Null }
        Copy-Item -Force $src $dst
    }
}

# 2. vercel-frontend: pure Vite/React/TypeScript frontend files for Vercel
$VercelFiles = @(
    "index.html",
    "package.json",
    "package-lock.json",
    "tsconfig.json",
    "vite.config.ts",
    "vercel.json",
    "components.json",
    ".env.example",
    "README.md"
)
foreach ($f in $VercelFiles) {
    $src = Join-Path $Root $f
    if (Test-Path $src) { Copy-Item -Force $src (Join-Path $VercelDir $f) }
}
foreach ($d in @("src", "public")) {
    $src = Join-Path $Root $d
    if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $VercelDir $d) }
}
if (Test-Path (Join-Path $Root "server\mitreCatalog.ts")) {
    New-Item -ItemType Directory -Force -Path (Join-Path $VercelDir "server") | Out-Null
    Copy-Item -Force (Join-Path $Root "server\mitreCatalog.ts") (Join-Path $VercelDir "server\mitreCatalog.ts")
}

# 3. render-backend: pure Python FastAPI backend + ML + YARA + DB schemas (secrets/DB excluded)
$RenderFiles = @("render.yaml", "docker-compose.yml", "requirements.txt", "Procfile")
foreach ($f in $RenderFiles) {
    $src = Join-Path $Root $f
    if (Test-Path $src) { Copy-Item -Force $src (Join-Path $RenderDir $f) }
}
# Copy backend excluding runtime DBs, caches, and local dev secrets
robocopy (Join-Path $Root "backend") (Join-Path $RenderDir "backend") /E /XD __pycache__ .pytest_cache quarantine .venv venv /XF *.db *.db-shm *.db-wal *.sqlite *.sqlite3 .env .env.* .dev_jwt_secret .local_permission_agent_key *.pyc | Out-Null
# Copy supporting backend folders
foreach ($d in @("yara-rules", "database")) {
    $src = Join-Path $Root $d
    if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $RenderDir $d) }
}
New-Item -ItemType Directory -Force -Path (Join-Path $RenderDir "ml") | Out-Null
Get-ChildItem (Join-Path $Root "ml") -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "saved_model.json" } | ForEach-Object {
    Copy-Item -Force $_.FullName (Join-Path $RenderDir "ml\$($_.Name)")
}

Write-Host "[OK] Created export bundles:"
Write-Host "  1. $GitHubDir"
Write-Host "  2. $VercelDir"
Write-Host "  3. $RenderDir"
