# Set environment variables for the current session
$toolsDir = Join-Path $PSScriptRoot ".tools"
$jdkDir = Join-Path $toolsDir "jdk-17"
$sdkDir = Join-Path $toolsDir "android-sdk"

$env:JAVA_HOME = $jdkDir
$env:ANDROID_HOME = $sdkDir

# Update Path for this session to make adb and sdkmanager accessible
$platformTools = Join-Path $sdkDir "platform-tools"
$cmdlineBin = Join-Path $sdkDir "cmdline-tools\latest\bin"
$env:PATH = "$platformTools;$cmdlineBin;$env:PATH"

if (-not (Test-Path (Join-Path $PSScriptRoot "gradlew.bat"))) {
    Write-Error "Gradle wrapper (gradlew.bat) not found. Please run setup.ps1 first."
    exit 1
}

if ($args.Count -eq 0) {
    Write-Host "Running default build: .\gradlew.bat assembleDebug..." -ForegroundColor Cyan
    .\gradlew.bat assembleDebug
} else {
    Write-Host "Running Gradle command: .\gradlew.bat $args..." -ForegroundColor Cyan
    .\gradlew.bat $args
}
