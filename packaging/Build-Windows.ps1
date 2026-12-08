[CmdletBinding()]
param(
    [ValidateSet('exe', 'msi', 'app-image')]
    [string] $Type = 'exe',
    [string] $JdkHome,
    [string] $WixBin,
    [switch] $DownloadWix,
    [switch] $SkipTests,
    [string] $WebsiteDownloadsDirectory,
    [switch] $SkipWebsitePublish
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-BuildTool {
    param([string] $Executable, [string[]] $Arguments, [string] $Description)
    Write-Host $Description
    & $Executable @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Description failed (exit $LASTEXITCODE)." }
}

function Find-WixTools {
    param([string] $ProjectRoot, [string] $RequestedBin, [bool] $MayDownload)
    if ($RequestedBin) {
        $candidate = [IO.Path]::GetFullPath($RequestedBin)
    } else {
        $installed = Get-Command candle.exe -ErrorAction SilentlyContinue
        if ($installed) { $candidate = Split-Path $installed.Source }
        else { $candidate = Join-Path $ProjectRoot '.tools/wix-3.14.1' }
    }
    if ((Test-Path -LiteralPath (Join-Path $candidate 'candle.exe')) -and
        (Test-Path -LiteralPath (Join-Path $candidate 'light.exe'))) { return $candidate }
    if (-not $MayDownload -or $RequestedBin) {
        throw 'Installer builds need WiX 3 candle.exe and light.exe. Supply -WixBin, or use -DownloadWix to download the pinned portable build tools into this project. End users do not need WiX.'
    }

    $toolsRoot = Join-Path $ProjectRoot '.tools'
    New-Item -ItemType Directory -Path $toolsRoot -Force | Out-Null
    $archive = Join-Path $toolsRoot 'wix314-binaries.zip'
    # Official portable release; pinned digest also used by WireGuard and Tauri.
    $uri = 'https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip'
    $expected = '6ac824e1642d6f7277d0ed7ea09411a508f6116ba6fae0aa5f2c7daa2ff43d31'
    if (-not (Test-Path -LiteralPath $archive)) {
        Write-Host 'Downloading WiX 3.14.1 build tools (no system installation)...'
        $previousProgress = $ProgressPreference
        try {
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $archive
        } finally { $ProgressPreference = $previousProgress }
    }
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) {
        throw "WiX archive SHA-256 does not match the pinned release. Remove only '$archive' and retry."
    }
    New-Item -ItemType Directory -Path $candidate -Force | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath $candidate -Force
    if (-not (Test-Path -LiteralPath (Join-Path $candidate 'candle.exe')) -or
        -not (Test-Path -LiteralPath (Join-Path $candidate 'light.exe'))) { throw 'The WiX archive does not contain the required tools.' }
    return $candidate
}

function New-BridgeIcon {
    param([string] $Path)
    Add-Type -AssemblyName System.Drawing
    $bitmap = New-Object Drawing.Bitmap 64, 64
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $background = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(37, 71, 142))
    $pen = New-Object Drawing.Pen ([Drawing.Color]::White), 5
    try {
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.FillRectangle($background, 0, 0, 64, 64)
        $graphics.DrawEllipse($pen, 12, 13, 23, 23)
        $graphics.DrawLine($pen, 32, 33, 51, 52)
        $graphics.DrawLine($pen, 43, 44, 50, 37)
        $graphics.DrawLine($pen, 49, 50, 56, 43)
        $icon = [Drawing.Icon]::FromHandle($bitmap.GetHicon())
        $stream = [IO.File]::Create($Path)
        try { $icon.Save($stream) } finally { $stream.Dispose(); $icon.Dispose() }
    } finally { $pen.Dispose(); $background.Dispose(); $graphics.Dispose(); $bitmap.Dispose() }
}

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or -not [Environment]::Is64BitProcess) {
    throw 'Build this Windows x64 package from a 64-bit PowerShell on Windows.'
}
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if (-not $JdkHome) {
    $jpackageCommand = Get-Command jpackage.exe -ErrorAction SilentlyContinue
    if (-not $jpackageCommand) { throw 'Install a JDK with jpackage and jlink on the build computer, or provide -JdkHome.' }
    $JdkHome = Split-Path (Split-Path $jpackageCommand.Source)
}
$JdkHome = [IO.Path]::GetFullPath($JdkHome)
$jpackage = Join-Path $JdkHome 'bin/jpackage.exe'
$jlink = Join-Path $JdkHome 'bin/jlink.exe'
foreach ($tool in @($jpackage, $jlink, (Join-Path $JdkHome 'bin/java.exe'))) {
    if (-not (Test-Path -LiteralPath $tool)) { throw "Required build tool not found: $tool" }
}
[xml] $pom = Get-Content -LiteralPath (Join-Path $projectRoot 'pom.xml')
$version = [string] $pom.project.version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Use a numeric release version (major.minor.patch) in pom.xml before creating an installer.' }
$applicationName = 'CDAC Token Bridge'
$jarName = "pkcs11-library-$version.jar"
$work = Join-Path $projectRoot ('target/windows-package-' + [Guid]::NewGuid().ToString('N'))
$inputDirectory = Join-Path $work 'input'
$imageDirectory = Join-Path $work 'image'
$runtimeDirectory = Join-Path $work 'runtime'
$compileDirectory = Join-Path $work 'maven'
$destination = Join-Path $projectRoot "dist/windows/$version"
New-Item -ItemType Directory -Path $inputDirectory, $imageDirectory, $destination -Force | Out-Null
$previousPath = $env:PATH
$previousJavaHome = $env:JAVA_HOME
Push-Location $projectRoot
try {
    $env:JAVA_HOME = $JdkHome
    $env:PATH = (Join-Path $JdkHome 'bin') + [IO.Path]::PathSeparator + $previousPath
    # Compile into a fresh directory so a running older portable image cannot
    # block a clean build or leave deleted classes in the next release.
    $mavenArguments = @('-q', "-Dbridge.build.directory=$compileDirectory", 'verify')
    if ($SkipTests) { $mavenArguments = @('-q', "-Dbridge.build.directory=$compileDirectory", '-DskipTests', 'package') }
    Invoke-BuildTool (Join-Path $projectRoot 'mvnw.cmd') $mavenArguments 'Building the bridge JAR...'
    Copy-Item -LiteralPath (Join-Path $compileDirectory $jarName) -Destination $inputDirectory
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'UserGuide.txt') -Destination $inputDirectory

    # Explicitly retain desktop, HTTP, EC, and SunPKCS11 support. jdeps alone cannot
    # discover the provider/module usage loaded dynamically by token middleware.
    $modules = 'java.se,jdk.crypto.cryptoki,jdk.crypto.ec,jdk.unsupported,jdk.charsets,jdk.zipfs'
    Invoke-BuildTool $jlink @('--module-path', (Join-Path $JdkHome 'jmods'), '--add-modules', $modules,
        '--output', $runtimeDirectory, '--strip-debug', '--no-header-files', '--no-man-pages', '--compress=2') 'Bundling the Java runtime...'
    $icon = Join-Path $work 'TokenBridge.ico'
    New-BridgeIcon $icon
    Invoke-BuildTool $jpackage @('--type', 'app-image', '--name', $applicationName,
        '--app-version', $version, '--vendor', 'RemoteSignin', '--description', 'Local USB-token PDF signing companion',
        '--input', $inputDirectory, '--main-jar', $jarName,
        '--main-class', 'org.springframework.boot.loader.launch.JarLauncher',
        '--arguments', '--desktop', '--java-options', '-Djava.awt.headless=false',
        '--runtime-image', $runtimeDirectory, '--icon', $icon, '--dest', $imageDirectory) 'Creating the desktop application...'
    $appImage = Join-Path $imageDirectory $applicationName

    $verification = Join-Path $work 'verification'
    New-Item -ItemType Directory -Path $verification -Force | Out-Null
    Invoke-BuildTool (Join-Path $JdkHome 'bin/javac.exe') @('--release', '17', '-d', $verification,
        (Join-Path $PSScriptRoot 'PackagedRuntimeCheck.java')) 'Compiling the bundled-runtime check...'
    Invoke-BuildTool (Join-Path $appImage 'runtime/bin/java.exe') @('-Djava.awt.headless=true', '-cp', $verification,
        'PackagedRuntimeCheck') 'Checking the bundled runtime without opening the application...'

    $zipName = "CDAC-Token-Bridge-$version-windows-x64.zip"
    $zipPath = Join-Path $destination $zipName
    # Only these named build artifacts are overwritten; no user installations or settings are modified.
    if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($imageDirectory, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $false)
    $artifacts = @($zipPath)

    if ($Type -ne 'app-image') {
        $wixTools = Find-WixTools $projectRoot $WixBin ([bool] $DownloadWix)
        $env:PATH = $wixTools + [IO.Path]::PathSeparator + $env:PATH
        $installer = Join-Path $destination "$applicationName-$version.$Type"
        if (Test-Path -LiteralPath $installer) { Remove-Item -LiteralPath $installer -Force }
        # WiX 3 uses legacy Windows path APIs. Keep its working paths short even
        # when the source checkout lives deep inside a user's Desktop folders.
        $installerWork = Join-Path ([IO.Path]::GetTempPath()) ('ctbi-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
        Invoke-BuildTool $jpackage @('--type', $Type, '--name', $applicationName,
            '--app-version', $version, '--app-image', $appImage, '--dest', $destination,
            '--vendor', 'RemoteSignin', '--description', 'Local USB-token PDF signing companion',
            '--install-dir', $applicationName, '--win-per-user-install', '--win-menu', '--win-shortcut',
            '--win-menu-group', 'Remote PDF Signing', '--win-dir-chooser',
            '--win-upgrade-uuid', '7eeed5b3-023c-4e53-8489-a87209a571b2',
            '--temp', $installerWork) 'Building the Windows installer...'
        if (-not (Test-Path -LiteralPath $installer)) { throw 'jpackage did not produce the expected installer.' }
        $artifacts += $installer
    }

    $checksums = foreach ($artifact in $artifacts) {
        $digest = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        "$digest  $([IO.Path]::GetFileName($artifact))"
    }
    $checksums | Set-Content -LiteralPath (Join-Path $destination 'SHA256SUMS.txt') -Encoding ASCII
    [ordered]@{ application='cdac-token-bridge'; version=$version; apiVersion=2; architecture='windows-x64';
        runtimeModules=$modules; jdkVersion=((& $jpackage --version) | Out-String).Trim();
        installerSigned=$false; buildUtc=[DateTime]::UtcNow.ToString('o') } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $destination 'build-manifest.json') -Encoding UTF8
    if (-not $SkipWebsitePublish) {
        if (-not $WebsiteDownloadsDirectory) {
            $clientRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot '../../client'))
            if (-not (Test-Path -LiteralPath (Join-Path $clientRoot 'package.json'))) {
                throw 'Frontend not found. Supply -WebsiteDownloadsDirectory or -SkipWebsitePublish for a standalone bridge release.'
            }
            $WebsiteDownloadsDirectory = Join-Path $clientRoot 'public/downloads'
        }
        $WebsiteDownloadsDirectory = [IO.Path]::GetFullPath($WebsiteDownloadsDirectory)
        New-Item -ItemType Directory -Path $WebsiteDownloadsDirectory -Force | Out-Null
        Copy-Item -LiteralPath $zipPath -Destination (Join-Path $WebsiteDownloadsDirectory $zipName) -Force
        $zipDigest = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $release = [ordered]@{ version=$version; platform='Windows x64'; fileName=$zipName;
            url="/downloads/$zipName"; sizeBytes=(Get-Item -LiteralPath $zipPath).Length; sha256=$zipDigest }
        $release | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $WebsiteDownloadsDirectory 'bridge-release.json') -Encoding UTF8
        Write-Host "Website ZIP and release manifest copied to $WebsiteDownloadsDirectory"
    }
    Write-Host "Packages ready in $destination"
    Write-Host "Portable application image retained at $appImage"
} finally {
    Pop-Location
    $env:PATH = $previousPath
    $env:JAVA_HOME = $previousJavaHome
}
