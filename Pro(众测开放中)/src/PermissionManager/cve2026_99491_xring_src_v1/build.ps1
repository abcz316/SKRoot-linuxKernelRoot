#Requires -Version 5.1
<#
.SYNOPSIS
    独立编译 CVE-2026-99491 root-only exploit（不经过 Gradle / Android App）。

.DESCRIPTION
    C 与 C++ 分开编译（C 用 clang，C++ 用 clang++），最后统一用 clang++ 静态链接：
      C   : xr99491.c / kernel_offsets.c / patch_json.c
      C++ : oneplus_bypass_bridge.cpp（SELinux 关掉后的 OnePlus/OPPO bypass）
    并链入 kernel_module_kit 的 libkernel_module_kit_static.a。
    产物是静态 ELF 可执行文件 out\xr99491，运行参数为 <script.sh> [module.ko]，
    ko 路径可省略（缺省 <script>.ko）。
    libc++ 走 -static-libstdc++ 静态并入二进制，不依赖 libc++_shared.so。

.PARAMETER NdkRoot
    NDK 根目录。需要包含 toolchains\llvm\prebuilt\windows-x86_64\bin\clang.exe。

.PARAMETER ApiLevel
    Android API level，与 android/app/build.gradle.kts 的 minSdk 保持一致（33）。

.PARAMETER Target
    clang target 前缀。本项目只有 arm64-v8a，固定 aarch64-linux-android。

.PARAMETER OutDir
    产物目录，默认脚本同级的 out。

.PARAMETER KitRoot
    kernel_module_kit 根目录（需含 include\module_err_def.h 和
    lib\libkernel_module_kit_static.a）。留空则自动搜索常见位置。

.PARAMETER Clean
    编译前清掉 obj 与 OutDir 里旧的 xr99491*。

.PARAMETER Strip
    默认开启：编译后用 llvm-strip --strip-debug 去掉 DWARF。静态 libc/libc++
    自带调试信息，去掉后体积明显变小，符号表仍保留。
    需要 DWARF 时传 -Strip:$false。

.EXAMPLE
    .\build.ps1

.EXAMPLE
    .\build.ps1 -NdkRoot D:\android-ndk-r30 -ApiLevel 33 -Clean

.EXAMPLE
    .\build.ps1 -Strip:$false    # 保留调试信息
#>
param(
    [string]$NdkRoot  = "C:\Users\abc\android-ndk-r26d",
    [string]$ApiLevel = "33",                       # matches app/build.gradle.kts minSdk
    [string]$Target   = "aarch64-linux-android",    # project is arm64-v8a only
    [string]$OutDir   = (Join-Path $PSScriptRoot "out"),
    [string]$KitRoot  = "",                         # kernel_module_kit 根目录
    [switch]$Clean,
    [bool]$Strip      = $true,                      # 默认 strip；$false 保留 DWARF
    [string]$JniDir   = (Join-Path $PSScriptRoot "..\app\src\main\jniLibs\arm64-v8a")   # 编译后复制到 App jniLibs
)

$ErrorActionPreference = "Stop"

$srcDir = Join-Path $PSScriptRoot "src"
$objDir = Join-Path $PSScriptRoot "obj"

# C sources: everything that is plain C
$sources = @(
    "xr99491.c",
    "kernel_offsets.c",
    "patch_json.c"
)

# C++ sources: SELinux 关掉后的 OnePlus/OPPO 设备绕过桥接
$cxxSources = @(
    "oneplus_bypass_bridge.cpp"
)

foreach ($s in ($sources + $cxxSources)) {
    $p = Join-Path $srcDir $s
    if (-not (Test-Path -LiteralPath $p)) {
        throw "找不到源码：$p"
    }
}

# ---- kernel_module_kit（C++ 桥接依赖）----
if (-not $KitRoot) {
    $candidates = @(
        (Join-Path $PSScriptRoot "kernel_module_kit"),
        # PermissionManager\cve2026_99491_xring_src_v1 -> Pro_version\testModule\kernel_module_kit
        (Join-Path $PSScriptRoot "..\..\testModule\kernel_module_kit"),
        (Join-Path $PSScriptRoot "..\..\..\testModule\kernel_module_kit")
    )
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath (Join-Path $cand "include\module_err_def.h")) {
            $KitRoot = (Resolve-Path -LiteralPath $cand).Path
            break
        }
    }
}

$kitInc = $null
$kitLib = $null
if ($KitRoot) {
    $kitInc = Join-Path $KitRoot "include"
    $kitLib = Join-Path $KitRoot "lib\libkernel_module_kit_static.a"
}
if (-not $kitInc -or -not (Test-Path -LiteralPath (Join-Path $kitInc "module_err_def.h"))) {
    throw ("module_err_def.h not found.`n" +
        "oneplus_bypass_bridge.cpp 需要 kernel_module_kit 的 include 目录。`n" +
        "用 -KitRoot <kit 根目录> 指定，或把 kit 放到 $PSScriptRoot\kernel_module_kit\。")
}
if (-not (Test-Path -LiteralPath $kitLib)) {
    throw "kernel_module_kit static lib not found: $kitLib"
}

# NDK 预编译工具链
$ndk      = (Resolve-Path -LiteralPath $NdkRoot).Path
$prebuilt = Join-Path $ndk "toolchains\llvm\prebuilt\windows-x86_64"
$clang    = Join-Path $prebuilt "bin\clang.exe"
$clangxx  = Join-Path $prebuilt "bin\clang++.exe"
$sysroot  = Join-Path $prebuilt "sysroot"

if (-not (Test-Path -LiteralPath $clang)) {
    throw "找不到 clang：$clang。请检查 -NdkRoot 是否指向 NDK 根目录。"
}
if (-not (Test-Path -LiteralPath $clangxx)) {
    throw "找不到 clang++：$clangxx。请检查 -NdkRoot 是否指向 NDK 根目录。"
}

$targetTriple = "$Target$ApiLevel"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path -LiteralPath $OutDir).Path
$out = Join-Path $OutDir "xr99491"

if ($Clean) {
    Remove-Item -Recurse -Force $objDir -ErrorAction SilentlyContinue
    Get-ChildItem -LiteralPath $OutDir -Filter "xr99491*" -File -ErrorAction SilentlyContinue |
        Remove-Item -Force
}

New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# 公共编译选项（C/C++ 共用；标准版本分开指定）
$commonFlags = @()
if (Test-Path -LiteralPath $sysroot) {
    $commonFlags += "--sysroot=$sysroot"
}
$commonFlags += @(
    "--target=$targetTriple"
    "-O2"
    "-Wall"
    "-Wno-unused-parameter"
    "-Wno-sign-compare"
    "-Wno-unused-function"
    "-I", $srcDir
)

$cFlags   = $commonFlags + @("-std=gnu11")
$cxxFlags = $commonFlags + @("-std=gnu++17", "-I", $kitInc)

$objects = New-Object System.Collections.Generic.List[string]

foreach ($src in $sources) {
    $srcPath = Join-Path $srcDir $src
    $objName = ($src -replace '[\\/]', '_') + ".o"
    $objPath = Join-Path $objDir $objName
    $objects.Add($objPath)
    Write-Host "CC  $src"
    & $clang @cFlags -c $srcPath -o $objPath
    if ($LASTEXITCODE -ne 0) { throw "编译失败：$src (clang rc=$LASTEXITCODE)" }
}

foreach ($src in $cxxSources) {
    $srcPath = Join-Path $srcDir $src
    $objName = ($src -replace '[\\/]', '_') + ".o"
    $objPath = Join-Path $objDir $objName
    $objects.Add($objPath)
    Write-Host "CXX $src"
    & $clangxx @cxxFlags -c $srcPath -o $objPath
    if ($LASTEXITCODE -ne 0) { throw "编译失败：$src (clang++ rc=$LASTEXITCODE)" }
}

Write-Host "NDK     : $ndk"
Write-Host "target  : $targetTriple"
Write-Host "kit     : $kitLib"
Write-Host "out     : $out"
Write-Host ""

# 必须用 clang++ 链接：C++ 桥接会带进 libc++ 符号。
# -static + -static-libstdc++：libc / libc++ / libc++abi 全部静态并入，产物不依赖
# libc++_shared.so（部分机型系统里没有这个动态库，动态链接一跑就找不到库）。
$ldFlags = @(
    "--target=$targetTriple"
    "-static"
    "-static-libstdc++"
    "-rdynamic"
    "-pthread"
    "-Wl,-z,max-page-size=16384"
    "-Wl,-z,common-page-size=16384"
)
if (Test-Path -LiteralPath $sysroot) {
    $ldFlags = @("--sysroot=$sysroot") + $ldFlags
}

Write-Host "LD  $out"
& $clangxx @ldFlags @($objects.ToArray()) $kitLib -lz -ldl -o $out
if ($LASTEXITCODE -ne 0) { throw "链接失败 (clang++ rc=$LASTEXITCODE)" }
if (-not (Test-Path -LiteralPath $out)) {
    throw "clang++ 返回 0 但没有产物：$out"
}

# 自检：DT_NEEDED 里不允许出现 libc++_shared.so（-static 下应基本没有 NEEDED）
$readelf = Join-Path $prebuilt "bin\llvm-readelf.exe"
if (Test-Path -LiteralPath $readelf) {
    $dyn = & $readelf -d $out
    if ($LASTEXITCODE -ne 0) { throw "llvm-readelf 读取失败：$out" }
    $needed = @($dyn | Select-String -Pattern "NEEDED" | ForEach-Object { $_.Line.Trim() })
    foreach ($line in $needed) { Write-Host "  $line" }
    if ($needed -match "libc\+\+_shared") {
        throw "libc++_shared.so 仍在 DT_NEEDED 里：静态 libc++ 没生效"
    }
} else {
    Write-Host "[warn] llvm-readelf.exe 缺失，跳过 libc++_shared.so 检查"
}

# 可选 strip：去掉静态 libc/libc++ 带进来的 DWARF（符号表保留）
if ($Strip) {
    $stripTool = Join-Path $prebuilt "bin\llvm-strip.exe"
    if (-not (Test-Path -LiteralPath $stripTool)) {
        throw "找不到 llvm-strip：$stripTool"
    }
    Write-Host "strip   : $stripTool --strip-debug"
    & $stripTool "--strip-debug" $out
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
$jniOut = Join-Path $JniDir "libcve2026_99491_xring_v1.so"
if (Test-Path -LiteralPath $JniDir -PathType Container) {
    Copy-Item -LiteralPath $out -Destination $jniOut -Force
    Write-Host "COPY    : $jniOut"
} else {
    Write-Host "[warn] jniLibs 不存在，跳过复制：$JniDir"
}

$hash = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash
Write-Host ("完成：{0:N0} B  SHA256={1}" -f $bytes.Length, $hash)
Write-Host "  C++ runtime: static (no libc++_shared.so)"
if (-not $Strip) {
    Write-Host "提示：未 strip，静态 libc/libc++ 带 DWARF，产物偏大；要小体积加 -Strip"
}
Write-Host ""
Write-Host "推送与运行（脚本路径必填，ko 路径可选，缺省 <script>.ko）："
Write-Host "  adb push `"$out`" /data/local/tmp/xr99491"
Write-Host "  adb push `"<root.sh>`" /data/local/tmp/root.sh"
Write-Host "  adb shell chmod 755 /data/local/tmp/xr99491"
Write-Host "  adb shell /data/local/tmp/xr99491 /data/local/tmp/root.sh [/data/local/tmp/module.ko]"
Write-Host ""
Write-Host "注意：必须以 shell（uid=2000）运行，不能 adb root 或 su -c 代跑。"
