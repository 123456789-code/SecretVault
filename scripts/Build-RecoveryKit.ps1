param(
    [string]$OutputDir
)
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot
if (-not $OutputDir) {
    $OutputDir = Join-Path $projectRoot 'artifacts\SecretVault-Recovery-Kit'
}

$immutableDir = Join-Path $OutputDir 'immutable'
$liveDir = Join-Path $OutputDir 'live'

if (Test-Path -LiteralPath $immutableDir) {
    Remove-Item -LiteralPath $immutableDir -Recurse -Force
}
[void][IO.Directory]::CreateDirectory($immutableDir)
[void][IO.Directory]::CreateDirectory($liveDir)

$recoveryProject = Join-Path $projectRoot 'SecretVault.Recovery\SecretVault.Recovery.csproj'
$publishTemp = Join-Path $OutputDir '_publish_tmp'
if (Test-Path -LiteralPath $publishTemp) {
    Remove-Item -LiteralPath $publishTemp -Recurse -Force
}

Write-Host '正在发布单文件自包含 SecretVault.Recovery.exe (win-x64)...'
& dotnet publish $recoveryProject `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=None `
    -p:DebugSymbols=false `
    -o $publishTemp `
    --disable-build-servers

if ($LASTEXITCODE -ne 0) {
    throw 'SecretVault.Recovery.exe 自包含单文件发布失败。'
}

Copy-Item -LiteralPath (Join-Path $publishTemp 'SecretVault.Recovery.exe') -Destination (Join-Path $immutableDir 'SecretVault.Recovery.exe') -Force
Remove-Item -LiteralPath $publishTemp -Recurse -Force

# 复制跨平台 Python 兜底脚本与算法白皮书
Copy-Item -LiteralPath (Join-Path $projectRoot 'recovery\recover.py') -Destination (Join-Path $immutableDir 'recover.py') -Force
Copy-Item -LiteralPath (Join-Path $projectRoot 'recovery\SPEC_v2.md') -Destination (Join-Path $immutableDir 'SPEC_v2.md') -Force

# 打包核心源码快照 SecretVault-src-v2.zip（仅包含核心源码与还原工具源码，排除 bin/obj/.git/artifacts）
$srcStage = Join-Path $OutputDir '_src_stage'
if (Test-Path -LiteralPath $srcStage) {
    Remove-Item -LiteralPath $srcStage -Recurse -Force
}
[void][IO.Directory]::CreateDirectory($srcStage)

$srcFolders = @('SecretVault.Core', 'SecretVault.Recovery', 'recovery')
foreach ($folder in $srcFolders) {
    $srcPath = Join-Path $projectRoot $folder
    $dstPath = Join-Path $srcStage $folder
    Get-ChildItem -LiteralPath $srcPath -Recurse -File | Where-Object {
        $_.FullName -notmatch '\\(bin|obj)\\'
    } | ForEach-Object {
        $rel = $_.FullName.Substring($srcPath.Length).TrimStart('\')
        $target = Join-Path $dstPath $rel
        [void][IO.Directory]::CreateDirectory((Split-Path $target))
        Copy-Item -LiteralPath $_.FullName -Destination $target -Force
    }
}

foreach ($topFile in @('SecretVault.slnx', 'LICENSE.txt', 'README.md')) {
    $fp = Join-Path $projectRoot $topFile
    if (Test-Path -LiteralPath $fp) {
        Copy-Item -LiteralPath $fp -Destination (Join-Path $srcStage $topFile) -Force
    }
}

$zipPath = Join-Path $immutableDir 'SecretVault-src-v2.zip'
Compress-Archive -Path (Join-Path $srcStage '*') -DestinationPath $zipPath -Force
Remove-Item -LiteralPath $srcStage -Recurse -Force

# 生成 SHA256SUMS.txt
$immutableFiles = @(
    'SecretVault.Recovery.exe',
    'recover.py',
    'SPEC_v2.md',
    'SecretVault-src-v2.zip'
)

$checksumLines = foreach ($name in $immutableFiles) {
    $filePath = Join-Path $immutableDir $name
    $hash = (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $name"
}

$checksumLines | Set-Content -Encoding ascii -LiteralPath (Join-Path $immutableDir 'SHA256SUMS.txt')

Write-Host "最小还原冷备包已生成：$OutputDir"
Write-Output $OutputDir
