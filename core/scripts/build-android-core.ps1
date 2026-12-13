param(
    [string]$NdkPath = "F:\android-ndk-r29",
    [string]$ApiLevel = "26",
    [string[]]$Abis = @("arm64-v8a", "armeabi-v7a", "x86_64")
)

$ErrorActionPreference = "Stop"

$coreDir = Split-Path -Parent $PSScriptRoot
$rootDir = Split-Path -Parent $coreDir
$jniLibs = Join-Path $rootDir "android\app\src\main\jniLibs"
$headerOut = Join-Path $rootDir "android\app\src\main\cpp\include"

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go toolchain ('go') not found in PATH. Install Go 1.23+ and retry."
}
if (-not (Test-Path $NdkPath)) {
    throw "Android NDK not found at '$NdkPath'. Pass -NdkPath <path>."
}

$toolchain = Join-Path $NdkPath "toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path $toolchain)) {
    throw "NDK LLVM toolchain not found at '$toolchain'."
}

New-Item -ItemType Directory -Force -Path $headerOut | Out-Null

$abiMap = @{
    "arm64-v8a"   = @{ GOARCH = "arm64"; GOARM = "";  CC = "aarch64-linux-android$ApiLevel-clang.cmd" }
    "armeabi-v7a" = @{ GOARCH = "arm";   GOARM = "7"; CC = "armv7a-linux-androideabi$ApiLevel-clang.cmd" }
    "x86_64"      = @{ GOARCH = "amd64"; GOARM = "";  CC = "x86_64-linux-android$ApiLevel-clang.cmd" }
}

Push-Location $coreDir
try {
    foreach ($abi in $Abis) {
        $cfg = $abiMap[$abi]
        if (-not $cfg) { throw "Unsupported ABI: $abi" }

        $outDir = Join-Path $jniLibs $abi
        New-Item -ItemType Directory -Force -Path $outDir | Out-Null
        $outSo = Join-Path $outDir "libvpngo.so"

        $env:GOOS = "android"
        $env:GOARCH = $cfg.GOARCH
        $env:GOARM = $cfg.GOARM
        $env:CGO_ENABLED = "1"
        $env:CC = Join-Path $toolchain $cfg.CC

        Write-Host "==> Building libvpngo.so for $abi (GOARCH=$($cfg.GOARCH), CC=$($env:CC))"
        go build -buildmode=c-shared -trimpath -ldflags="-s -w" -o $outSo ./cmd/android_cgo
        if ($LASTEXITCODE -ne 0) {
            throw "go build failed for $abi with exit code $LASTEXITCODE"
        }

        $genHeader = Join-Path $outDir "libvpngo.h"
        if (Test-Path $genHeader) {
            Copy-Item -Path $genHeader -Destination (Join-Path $headerOut "libvpngo.h") -Force
            Remove-Item -Path $genHeader -Force
        }
    }
    Write-Host "SUCCESS: Built libvpngo.so for $($Abis -join ', ')"
} finally {
    Pop-Location
}
