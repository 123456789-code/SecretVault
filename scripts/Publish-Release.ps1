param(
    [string]$InstallerCompiler
)
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot
$wpfProject = Join-Path $projectRoot 'SecretVault.Wpf\SecretVault.Wpf.csproj'
$version = ([xml](Get-Content -LiteralPath $wpfProject -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw "无效的三段式版本号：$version"
}

$releasePath = Join-Path $projectRoot ("artifacts\v$version-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$payload = Join-Path $releasePath 'app'
[void][IO.Directory]::CreateDirectory($releasePath)

& dotnet publish $wpfProject `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -o $payload `
    --disable-build-servers `
    -p:DebugType=None `
    -p:DebugSymbols=false

if ($LASTEXITCODE -ne 0) {
    throw '自包含发布失败。'
}

# 编译零依赖原生 C++ 最小解密器并随主程序打包至 recovery\ 目录（供“导出完整自解义包”功能使用）
$recoveryExeInApp = Join-Path $payload 'recovery\SecretVault.Recovery.exe'
& (Join-Path $PSScriptRoot 'Build-RecoveryCli.ps1') -OutputExePath $recoveryExeInApp

# 自包含可执行文件启动烟测
$exePath = Join-Path $payload 'SecretVault.exe'
$check = Start-Process -FilePath $exePath -ArgumentList '--version' -WindowStyle Hidden -PassThru -Wait
if ($check.ExitCode -ne 0) {
    throw "自包含启动检查失败，退出码：$($check.ExitCode)"
}

if ($InstallerCompiler) {
    $issPath = Join-Path $projectRoot 'installer\SecretVault.iss'
    & $InstallerCompiler "/DAppVersion=$version" "/DSourceDir=$payload" "/DReleaseDir=$releasePath" $issPath
    if ($LASTEXITCODE -ne 0) {
        throw '编译 Inno Setup 安装程序失败。'
    }

    $setup = Join-Path $releasePath "SecretVault-$version-Setup-x64.exe"
    $hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $setup)" | Set-Content -Encoding ascii -LiteralPath (Join-Path $releasePath 'SHA256SUMS.txt')
    Write-Output $setup
}
else {
    Write-Output $payload
}
