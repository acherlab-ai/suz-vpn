[CmdletBinding()]
param(
    [string]$Version = "1.1.0",
    [string]$Configuration = "Release",
    [string]$OutputDirectory = "",
    [switch]$SkipTests
)

# Builds SUZ VPN release artifacts:
#   SUZ-VPN-<version>-win-x64.zip
#   SUZ-VPN-<version>-win-arm64.zip
#   suz-vpn-backend-<version>-linux-x64.tar.gz
#   SHA256SUMS.txt
# Works with Windows PowerShell 5.1 and PowerShell 7.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $repoRoot "artifacts\release"
}
$OutputDirectory = [System.IO.Path]::GetFullPath($OutputDirectory)

if ($Version -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
    throw "Version must look like 1.2.3 (received '$Version')."
}
$numericVersion = "$Version.0"

$dotnetCommand = Get-Command dotnet -ErrorAction SilentlyContinue
if ($null -eq $dotnetCommand) {
    throw "dotnet SDK 8 was not found in PATH. Install the .NET 8 SDK or set DOTNET_ROOT and PATH."
}
$dotnet = $dotnetCommand.Source

function Invoke-Tool {
    param(
        [string]$FilePath,
        [string[]]$Arguments,
        [string]$Description
    )

    Write-Host "==> $Description"
    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Description failed with exit code $LASTEXITCODE."
    }
}

# 1) Tests
if (-not $SkipTests) {
    Invoke-Tool $dotnet @(
        "test", (Join-Path $repoRoot "tests\SuzVpn.Core.Tests\SuzVpn.Core.Tests.csproj"),
        "-c", $Configuration, "--nologo", "-v", "minimal"
    ) "Core tests"

    Invoke-Tool $dotnet @(
        "test", (Join-Path $repoRoot "tests\SuzVpn.Backend.Tests\SuzVpn.Backend.Tests.csproj"),
        "-c", $Configuration, "--nologo", "-v", "minimal"
    ) "Backend tests"
}

# 2) Staging
if (Test-Path -LiteralPath $OutputDirectory) {
    Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutputDirectory | Out-Null

$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("suz-vpn-build-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $stageRoot | Out-Null
Add-Type -AssemblyName System.IO.Compression.FileSystem

try {
    $clientProject = Join-Path $repoRoot "src\SuzVpn.Client\SuzVpn.Client.csproj"
    $backendProject = Join-Path $repoRoot "backend\SuzVpn.Backend\SuzVpn.Backend.csproj"

    # 3) Windows client (win-x64, win-arm64) - self-contained single-file WPF executable
    foreach ($rid in @("win-x64", "win-arm64")) {
        $clientStage = Join-Path $stageRoot "client-$rid"
        New-Item -ItemType Directory -Force -Path $clientStage | Out-Null

        Invoke-Tool $dotnet @(
            "publish", $clientProject,
            "-c", $Configuration,
            "-r", $rid,
            "--self-contained", "true",
            "-p:PublishSingleFile=true",
            "-p:IncludeNativeLibrariesForSelfExtract=true",
            "-p:EnableCompressionInSingleFile=true",
            "-p:DebugType=none",
            "-p:DebugSymbols=false",
            "-p:Version=$Version",
            "-p:AssemblyVersion=$numericVersion",
            "-p:FileVersion=$numericVersion",
            "-p:InformationalVersion=$Version",
            "-o", $clientStage
        ) "Publish Windows client ($rid)"

        $exePath = Join-Path $clientStage "SUZ-VPN.exe"
        if (-not (Test-Path -LiteralPath $exePath)) {
            throw "Expected client executable was not produced: $exePath"
        }

        $readme = @(
            "SUZ VPN $Version - Windows client ($rid)",
            "",
            "1. Install WireGuard for Windows from https://www.wireguard.com/install/ (official MSI, same architecture).",
            "2. Run SUZ-VPN.exe as Administrator (the app requests elevation).",
            "3. Open Settings: in GitHub mode (recommended) enter the repo link (https://github.com/<owner>/<repo>) and a fine-grained GitHub token with Actions read/write on that repo.",
            "   The client auto-detects the default branch and vpn-session.yml; the repo needs workflow vpn-session.yml and secrets SUZ_API_URL / SUZ_API_TOKEN for the self-managed VPS backend (1.1.0+).",
            "   Direct API mode (advanced) asks for the HTTPS Backend URL and API token instead.",
            "   Tokens are stored in Windows Credential Manager, never in client.json or logs.",
            "4. Create a session (Khoi tao von) and then connect (Ket noi).",
            "5. IP rotation (Doi IP) needs at least two exit IPv4 addresses configured on the VPS (SUZ_EXIT_IPS).",
            "",
            "GitHub Actions is control plane only: runners never carry VPN traffic. The backend seals each session envelope to a one-time client X25519 key, and the client decrypts the short-lived artifact locally, so even a public repository never exposes the WireGuard preshared key.",
            "Kill Switch uses Windows Firewall ActiveStore only and is applied after the tunnel and public IP are verified.",
            "RDP (TCP 3389) traffic over the physical NIC is kept outside the tunnel by design.",
            "IPv4 full tunnel; IPv6 is not routed through the tunnel in v1."
        ) -join "`r`n"
        [System.IO.File]::WriteAllText((Join-Path $clientStage "README.txt"), $readme, (New-Object System.Text.UTF8Encoding($false)))

        $zipName = "SUZ-VPN-$Version-$rid.zip"
        $zipPath = Join-Path $OutputDirectory $zipName
        [System.IO.Compression.ZipFile]::CreateFromDirectory($clientStage, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)
    }

    # 4) Backend for Debian/Ubuntu VPS (linux-x64) + deploy files
    $backendStage = Join-Path $stageRoot "backend-linux-x64"
    New-Item -ItemType Directory -Force -Path $backendStage | Out-Null

    Invoke-Tool $dotnet @(
        "publish", $backendProject,
        "-c", $Configuration,
        "-r", "linux-x64",
        "--self-contained", "true",
        "-p:PublishSingleFile=true",
        "-p:IncludeNativeLibrariesForSelfExtract=true",
        "-p:DebugType=none",
        "-p:DebugSymbols=false",
        "-p:Version=$Version",
        "-p:AssemblyVersion=$numericVersion",
        "-p:FileVersion=$numericVersion",
        "-p:InformationalVersion=$Version",
        "-o", $backendStage
    ) "Publish Linux backend (linux-x64)"

    $backendBinary = Join-Path $backendStage "suz-vpn-backend"
    if (-not (Test-Path -LiteralPath $backendBinary)) {
        throw "Expected backend binary was not produced: $backendBinary"
    }

    $deployFiles = @("install.sh", "suz-vpn-api.service", "Caddyfile.example", "backend.env.example")
    foreach ($file in $deployFiles) {
        $source = Join-Path $repoRoot ("backend\deploy\" + $file)
        if (-not (Test-Path -LiteralPath $source)) {
            throw "Missing deploy file: $source"
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $backendStage $file) -Force
    }

    $tarName = "suz-vpn-backend-$Version-linux-x64.tar.gz"
    $tarPath = Join-Path $OutputDirectory $tarName
    $tarCommand = Get-Command tar.exe -ErrorAction SilentlyContinue
    if ($null -eq $tarCommand) {
        $tarCommand = Get-Command tar -ErrorAction SilentlyContinue
    }
    if ($null -eq $tarCommand) {
        throw "tar was not found in PATH; it is required to create $tarName."
    }

    $tarInputs = @("suz-vpn-backend") + $deployFiles
    Invoke-Tool $tarCommand.Source (@("-czf", $tarPath, "-C", $backendStage) + $tarInputs) "Create backend archive ($tarName)"

    # 5) Checksums
    $artifactFiles = @(Get-ChildItem -LiteralPath $OutputDirectory -File | Sort-Object Name)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($artifact in $artifactFiles) {
            $stream = [System.IO.File]::OpenRead($artifact.FullName)
            try {
                $hashBytes = $sha.ComputeHash($stream)
            }
            finally {
                $stream.Dispose()
            }
            $hash = ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToLowerInvariant()
            $lines.Add("$hash  $($artifact.Name)")
        }
    }
    finally {
        $sha.Dispose()
    }

    $sumsPath = Join-Path $OutputDirectory "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText($sumsPath, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))

    Write-Host ""
    Write-Host "SUZ VPN $Version artifacts written to $OutputDirectory"
    Get-ChildItem -LiteralPath $OutputDirectory -File | Sort-Object Name | ForEach-Object {
        $sizeMb = [Math]::Round($_.Length / 1MB, 2)
        Write-Host ("  {0,-44} {1,8} MB" -f $_.Name, $sizeMb)
    }
    Write-Host ""
    Get-Content -LiteralPath $sumsPath
}
finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
