param(
    [Parameter(Mandatory = $true)]
    [string]$OutputExePath
)
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path $PSScriptRoot
$srcDir = Join-Path $projectRoot 'SecretVault.Recovery'
$fullOutExe = [IO.Path]::GetFullPath($OutputExePath)
$outDir = Split-Path $fullOutExe
[void][IO.Directory]::CreateDirectory($outDir)

$objDir = Join-Path $outDir ('_recovery_obj_' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($objDir)

try {
    $clFlags = "/nologo /std:c++20 /O2 /MT /EHsc /utf-8 /W4 /WX `"$srcDir\main.cpp`" `"$srcDir\vault_recovery.cpp`" `"$srcDir\crypto_primitives.cpp`" /Fe:`"$fullOutExe`" /Fo:`"$objDir\\`" /link /OPT:REF /OPT:ICF bcrypt.lib"

    $clCmd = Get-Command cl.exe -ErrorAction SilentlyContinue
    if ($clCmd) {
        cmd /c "cl $clFlags"
    }
    else {
        $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        if (-not (Test-Path -LiteralPath $vswhere)) {
            throw '未找到 cl.exe 或 vswhere.exe，无法编译原生 C++ 版 SecretVault.Recovery.exe。'
        }

        $vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
        if (-not $vsPath) {
            throw '未找到包含 MSVC x64 工具链的 Visual Studio 安装。'
        }

        $vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
        if (-not (Test-Path -LiteralPath $vcvars)) {
            throw "找不到 vcvars64.bat：$vcvars"
        }

        cmd /c "call `"$vcvars`" >nul && cl $clFlags"
    }

    if ($LASTEXITCODE -ne 0) {
        throw "编译原生 C++ 版 SecretVault.Recovery.exe 失败（退出码：$LASTEXITCODE）。"
    }

    $exeInfo = Get-Item -LiteralPath $fullOutExe
    Write-Host ("已编译原生 C++ SecretVault.Recovery.exe：{0} ({1:N1} KB)" -f $exeInfo.FullName, ($exeInfo.Length / 1024.0))
}
finally {
    if (Test-Path -LiteralPath $objDir) {
        Remove-Item -LiteralPath $objDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
