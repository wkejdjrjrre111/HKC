# HKC 构建脚本：三个 DLL + 一个 exe，全部静态链接运行库
$ErrorActionPreference = 'Stop'
$root = 'E:\HKC'
$src  = Join-Path $root 'src'
$out  = Join-Path $root 'build'
$bin  = 'C:\Users\Administrator\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin'
$gxx  = Join-Path $bin 'g++.exe'
$wr   = Join-Path $bin 'windres.exe'

New-Item -ItemType Directory -Force -Path $out | Out-Null
$common = @('-std=c++17', '-O2', '-DUNICODE', '-D_UNICODE', '-Wall', '-Wno-unused-variable',
            '-static', '-static-libgcc', '-static-libstdc++', '-municode')

function Build($target, $files, $libs, $extra) {
    $args = @() + $common + $extra + $files + @('-o', (Join-Path $out $target)) + $libs
    Write-Host "==> $target"
    & $gxx @args
    if ($LASTEXITCODE -ne 0) { throw "编译失败：$target" }
}

# 应用图标资源（HKC.exe 内嵌 ID 1 的图标；MSI 的 ARPPRODUCTICON 也从 exe 取）
Write-Host "==> appres.o"
Push-Location $src
& $wr (Join-Path $src 'app.rc') -O coff -o (Join-Path $out 'appres.o')
$wrc = $LASTEXITCODE
Pop-Location
if ($wrc -ne 0) { throw "资源编译失败：app.rc" }

Build 'HKC Protection Engine Core.dll' @((Join-Path $src 'engine.cpp')) `
      @('-lwinhttp', '-lwintrust', '-lcrypt32', '-lpsapi', '-ladvapi32', '-luser32') @('-shared')

Build 'Malware Scan.dll' @((Join-Path $src 'scan.cpp')) `
      @('-lwintrust', '-lcrypt32', '-ladvapi32', '-lshell32', '-lole32', '-luser32') @('-shared')

Build 'PagUI.dll' @((Join-Path $src 'ui.cpp')) `
      @('-lgdi32', '-luser32', '-lcomdlg32', '-lshell32', '-ladvapi32', '-lwinhttp', '-lwintrust', '-lcrypt32', '-lole32', '-luuid') @('-shared')

Build 'HKC.exe' @((Join-Path $src 'main.cpp'), (Join-Path $out 'appres.o')) @('-luser32', '-lshell32', '-lgdi32') @()

Get-ChildItem $out | Select-Object Name, Length | Format-Table -AutoSize
