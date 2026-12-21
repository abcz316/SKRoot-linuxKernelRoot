#Requires -Version 5.1
<#
.SYNOPSIS
    独立编译 CVE-2026-145930 DirtyWrap exploit（不经过 Gradle / Android App）。

.DESCRIPTION
    编译并链接为静态 ELF 可执行文件 out\dw_ko_loader，链接完成后复制到
    app\src\main\jniLibs\arm64-v8a\libcve2026_145930_dirtywrap_v1.so。

.PARAMETER NdkRoot
    NDK 根目录。需要包含 toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe。

.PARAMETER ApiLevel
    Android API level，与 app/build.gradle.kts 的 minSdk 保持一致（33）。

.PARAMETER Target
    clang target 前缀。本项目只有 arm64-v8a，固定 aarch64-linux-android。

.PARAMETER OutDir
    产物目录，默认脚本同级的 out。

.PARAMETER Clean
    编译前清掉 obj 与 OutDir 里旧的 dw_ko_loader*。

.PARAMETER Strip
    默认开启：编译后用 llvm-strip --strip-all 去掉符号。需要符号时传 -Strip:$false。

.PARAMETER JniDir
    编译后复制的 App jniLibs 目录。
#>
param(
    [string]$NdkRoot  = "C:\Users\abc\android-ndk-r26d",
    [string]$ApiLevel = "33",                       # matches app/build.gradle.kts minSdk
    [string]$Target   = "aarch64-linux-android",    # project is arm64-v8a only
    [string]$OutDir   = (Join-Path $PSScriptRoot "out"),
    [switch]$Clean,
    [bool]$Strip      = $true,                      # 默认 strip；$false 保留符号
    [string]$JniDir   = (Join-Path $PSScriptRoot "..\app\src\main\jniLibs\arm64-v8a")   # 编译后复制到 App jniLibs
)

$ErrorActionPreference = "Stop"

$srcDir = Join-Path $PSScriptRoot "src"
$objDir = Join-Path $PSScriptRoot "obj"

$sources = @(
    "exp_dw.c",
    "elf_parser.c",
    "splicehelper.c",
    "syscalls.S"
)

foreach ($s in $sources) {
    $p = Join-Path $srcDir $s
    if (-not (Test-Path -LiteralPath $p)) {
        throw "找不到源码：$p"
    }
}

# NDK 预编译工具链
$ndk      = (Resolve-Path -LiteralPath $NdkRoot).Path
$prebuilt = Join-Path $ndk "toolchains\llvm\prebuilt\windows-x86_64"
$clang    = Join-Path $prebuilt "bin\clang.exe"
$sysroot  = Join-Path $prebuilt "sysroot"

if (-not (Test-Path -LiteralPath $clang)) {
    throw "找不到 clang：$clang。请检查 -NdkRoot 是否指向 NDK 根目录。"
}

$targetTriple = "$Target$ApiLevel"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$out = Join-Path $OutDir "dw_ko_loader"

if ($Clean) {
    Remove-Item -Recurse -Force $objDir -ErrorAction SilentlyContinue
    foreach ($old in (Get-ChildItem -LiteralPath $OutDir -Filter "dw_ko_loader*" -File -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $old.FullName -Force
    }
}

New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# 复制源码到工作目录（exp_dw.c 通过 .incbin "splicehelper" 嵌入辅助程序）
foreach ($f in @('exp_dw.c', 'elf_parser.c', 'libcxx.S', 'include.inc', 'splicehelper.c', 'syscalls.S')) {
    Copy-Item -LiteralPath (Join-Path $srcDir $f) -Destination (Join-Path $objDir $f) -Force
}

$commonFlags = @()
if (Test-Path -LiteralPath $sysroot) {
    $commonFlags += "--sysroot=$sysroot"
}
$commonFlags += @(
    "--target=$targetTriple"
    "-O2"
    "-static"
    "-ffunction-sections"
    "-fdata-sections"
    "-fno-unwind-tables"
    "-fno-asynchronous-unwind-tables"
    "-fno-stack-protector"
    "-fomit-frame-pointer"
    "-I", $objDir
)

Write-Host "NDK     : $ndk"
Write-Host "target  : $targetTriple"
Write-Host "out     : $out"
Write-Host ""

Push-Location $objDir
try {
    # 1) 生成并编译 splicehelper（随后被 exp_dw.c 嵌入）
    Write-Host "CC  splicehelper.c + syscalls.S"
    & $clang "--target=$targetTriple" -nostdlib -static -ffreestanding `
        -fno-stack-protector -fomit-frame-pointer `
        -o splicehelper splicehelper.c syscalls.S '-Wl,-z,max-page-size=4096'
    if ($LASTEXITCODE -ne 0) { throw "编译失败：splicehelper (clang rc=$LASTEXITCODE)" }

    # 2) 编译目标文件
    Write-Host "CC  exp_dw.c"
    & $clang @commonFlags -c exp_dw.c -o exp_dw.o
    if ($LASTEXITCODE -ne 0) { throw "编译失败：exp_dw.c (clang rc=$LASTEXITCODE)" }
    Remove-Item 'splicehelper' -Force

    Write-Host "CC  elf_parser.c"
    & $clang @commonFlags -c elf_parser.c -o elf_parser.o
    if ($LASTEXITCODE -ne 0) { throw "编译失败：elf_parser.c (clang rc=$LASTEXITCODE)" }

    Write-Host "CC  libcxx.S"
    & $clang "--target=$targetTriple" -c libcxx.S -o libcxx.o
    if ($LASTEXITCODE -ne 0) { throw "编译失败：libcxx.S (clang rc=$LASTEXITCODE)" }

    # 3) 链接
    Write-Host "LD  $out"
    & $clang @commonFlags -o $out exp_dw.o elf_parser.o libcxx.o `
        '-Wl,-z,max-page-size=16384' '-Wl,--gc-sections' '-Wl,--build-id=sha1'
    if ($LASTEXITCODE -ne 0) { throw "链接失败 (clang rc=$LASTEXITCODE)" }
}
finally {
    Pop-Location
}

if (-not (Test-Path -LiteralPath $out)) {
    throw "clang 返回 0 但没有产物：$out"
}

# 可选 strip
if ($Strip) {
    $stripTool = Join-Path $prebuilt "bin\llvm-strip.exe"
    if (-not (Test-Path -LiteralPath $stripTool)) {
        throw "找不到 llvm-strip：$stripTool"
    }
    Write-Host "strip   : $stripTool --strip-all"
    & $stripTool "--strip-all" $out
    if ($LASTEXITCODE -ne 0) {
        throw "strip 失败 (llvm-strip rc=$LASTEXITCODE)"
    }
}

# 校验确实是 64 位 ARM 的静态 ELF 可执行文件
$bytes = [IO.File]::ReadAllBytes($out)
if ($bytes.Length -lt 20 -or
    $bytes[0] -ne 0x7F -or $bytes[1] -ne 0x45 -or
    $bytes[2] -ne 0x4C -or $bytes[3] -ne 0x46) {
    throw "产物不是 ELF：$out"
}
$machine = [BitConverter]::ToUInt16($bytes, 18)
if ($machine -ne 183) {
    throw ("产物架构不是 aarch64（e_machine={0}）：{1}" -f $machine, $out)
}
$eType = [BitConverter]::ToUInt16($bytes, 16)
if ($eType -ne 2) {
    Write-Warning "e_type=$eType，预期 2 (ET_EXEC)。若设备拒绝执行，检查 -static 选项。"
}

# 复制到 App jniLibs（以 .so 命名打包进 APK 的 lib\arm64-v8a）
$jniOut = Join-Path $JniDir "libcve2026_145930_dirtywrap_v1.so"
if (Test-Path -LiteralPath $JniDir -PathType Container) {
    Copy-Item -LiteralPath $out -Destination $jniOut -Force
    Write-Host "COPY    : $jniOut"
} else {
    Write-Host "[warn] jniLibs 不存在，跳过复制：$JniDir"
}

$hash = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash
Write-Host ("完成：{0:N0} B  SHA256={1}" -f $bytes.Length, $hash)
if (-not $Strip) {
    Write-Host "提示：未 strip，产物偏大；要小体积加 -Strip"
}
