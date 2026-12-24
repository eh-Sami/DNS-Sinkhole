# Enforce TLS 1.2/1.3 for downloads
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$toolsDir = Join-Path $PSScriptRoot ".tools"
if (-not (Test-Path $toolsDir)) {
    New-Item -ItemType Directory -Path $toolsDir | Out-Null
}

# --- Phase 1: Download & Extract JDK 17 ---
$jdkDir = Join-Path $toolsDir "jdk-17"
if (-not (Test-Path $jdkDir)) {
    $jdkZip = Join-Path $toolsDir "jdk17.zip"
    $jdkTemp = Join-Path $toolsDir "jdk-17-temp"
    
    Write-Host "Downloading Eclipse Temurin JDK 17..." -ForegroundColor Cyan
    $jdkUrl = "https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse"
    Invoke-WebRequest -Uri $jdkUrl -OutFile $jdkZip -UseBasicParsing
    
    Write-Host "Extracting JDK 17..." -ForegroundColor Cyan
    if (Test-Path $jdkTemp) { Remove-Item -Path $jdkTemp -Recurse -Force }
    Expand-Archive -Path $jdkZip -DestinationPath $jdkTemp
    
    $extractedFolder = Get-ChildItem $jdkTemp | Where-Object { $_.PSIsContainer } | Select-Object -First 1
    Move-Item -Path $extractedFolder.FullName -Destination $jdkDir
    
    # Cleanup temp
    Remove-Item -Path $jdkTemp -Recurse -Force
    Remove-Item -Path $jdkZip -Force
    Write-Host "JDK 17 successfully installed at $jdkDir" -ForegroundColor Green
} else {
    Write-Host "JDK 17 already exists at $jdkDir" -ForegroundColor Yellow
}

# --- Phase 2: Download & Extract Android Command-Line Tools ---
$sdkDir = Join-Path $toolsDir "android-sdk"
$cmdlineLatestDir = Join-Path $sdkDir "cmdline-tools\latest"

if (-not (Test-Path $cmdlineLatestDir)) {
    $cmdlineZip = Join-Path $toolsDir "cmdline-tools.zip"
    $cmdlineTemp = Join-Path $toolsDir "cmdline-temp"
    
    Write-Host "Downloading Android SDK Command-Line Tools..." -ForegroundColor Cyan
    $cmdlineUrl = "https://dl.google.com/android/repository/commandlinetools-win-11076708_latest.zip"
    Invoke-WebRequest -Uri $cmdlineUrl -OutFile $cmdlineZip -UseBasicParsing
    
    Write-Host "Extracting Command-Line Tools..." -ForegroundColor Cyan
    if (Test-Path $cmdlineTemp) { Remove-Item -Path $cmdlineTemp -Recurse -Force }
    Expand-Archive -Path $cmdlineZip -DestinationPath $cmdlineTemp
    
    $targetParent = Join-Path $sdkDir "cmdline-tools"
    if (-not (Test-Path $targetParent)) {
        New-Item -ItemType Directory -Path $targetParent | Out-Null
    }
    
    # Move cmdline-tools directory to cmdline-tools\latest
    Move-Item -Path (Join-Path $cmdlineTemp "cmdline-tools") -Destination $cmdlineLatestDir
    
    # Cleanup temp
    Remove-Item -Path $cmdlineTemp -Recurse -Force
    Remove-Item -Path $cmdlineZip -Force
    Write-Host "Android Command-Line Tools installed at $cmdlineLatestDir" -ForegroundColor Green
} else {
    Write-Host "Android Command-Line Tools already exist at $cmdlineLatestDir" -ForegroundColor Yellow
}

# --- Phase 3: Run sdkmanager to Install SDK Components ---
Write-Host "Configuring local environment to run sdkmanager..." -ForegroundColor Cyan
$env:JAVA_HOME = $jdkDir
$sdkmanager = Join-Path $cmdlineLatestDir "bin\sdkmanager.bat"

# Accept SDK licenses
Write-Host "Accepting Android SDK licenses..." -ForegroundColor Cyan
$yes = @("y") * 30
$yes | & $sdkmanager --sdk_root=$sdkDir --licenses

# Install platforms, build-tools, and platform-tools
Write-Host "Installing platforms;android-34, build-tools;34.0.0, and platform-tools..." -ForegroundColor Cyan
& $sdkmanager --sdk_root=$sdkDir "platforms;android-34" "build-tools;34.0.0" "platform-tools"
Write-Host "Android SDK components installed successfully." -ForegroundColor Green

# --- Phase 4: Download Gradle and Generate Wrapper ---
if (-not (Test-Path (Join-Path $PSScriptRoot "gradlew.bat"))) {
    $gradleZip = Join-Path $toolsDir "gradle.zip"
    $gradleTemp = Join-Path $toolsDir "gradle-temp"
    
    Write-Host "Downloading Gradle 8.5..." -ForegroundColor Cyan
    $gradleUrl = "https://services.gradle.org/distributions/gradle-8.5-bin.zip"
    Invoke-WebRequest -Uri $gradleUrl -OutFile $gradleZip -UseBasicParsing
    
    Write-Host "Extracting Gradle 8.5..." -ForegroundColor Cyan
    if (Test-Path $gradleTemp) { Remove-Item -Path $gradleTemp -Recurse -Force }
    Expand-Archive -Path $gradleZip -DestinationPath $gradleTemp
    
    $gradleBinFolder = Get-ChildItem $gradleTemp | Where-Object { $_.PSIsContainer } | Select-Object -First 1
    $gradleBat = Join-Path $gradleBinFolder.FullName "bin\gradle.bat"
    
    Write-Host "Generating local Gradle wrapper..." -ForegroundColor Cyan
    & $gradleBat wrapper --gradle-version 8.5 --distribution-type bin
    
    # Stop the Gradle Daemon so we can delete the temp files immediately without locks
    Write-Host "Stopping Gradle Daemon..." -ForegroundColor Cyan
    & $gradleBat --stop
    
    # Cleanup temp
    Remove-Item -Path $gradleTemp -Recurse -Force
    Remove-Item -Path $gradleZip -Force
    Write-Host "Gradle wrapper generated successfully." -ForegroundColor Green
} else {
    Write-Host "Gradle wrapper already exists in the project root." -ForegroundColor Yellow
}

Write-Host "Android command-line compiler tools setup is complete!" -ForegroundColor Green
