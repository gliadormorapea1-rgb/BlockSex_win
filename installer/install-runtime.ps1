$ErrorActionPreference = "Stop"

function Test-HisnDesktopRuntime {
    $dotnet = Join-Path $env:ProgramFiles "dotnet\dotnet.exe"
    if (-not (Test-Path $dotnet)) { return $false }
    $runtimes = & $dotnet --list-runtimes 2>$null
    if ($LASTEXITCODE -ne 0) { return $false }
    return [bool]($runtimes | Where-Object { $_ -match '^Microsoft\.WindowsDesktop\.App 8\.' })
}

if (Test-HisnDesktopRuntime) { exit 0 }

$downloadPath = Join-Path $env:TEMP "HisnWindows-WindowsDesktopRuntime-8-x64.exe"
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -Uri "https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe" -OutFile $downloadPath -UseBasicParsing

    $signature = Get-AuthenticodeSignature -FilePath $downloadPath
    if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
        $signature.SignerCertificate.Subject -notmatch "Microsoft") {
        throw "The downloaded .NET Desktop Runtime installer does not have a valid Microsoft signature."
    }

    $process = Start-Process -FilePath $downloadPath -ArgumentList @("/install", "/quiet", "/norestart") -Wait -PassThru
    if ($process.ExitCode -notin @(0, 3010)) {
        throw "The .NET Desktop Runtime installer failed with exit code $($process.ExitCode)."
    }

    if (-not (Test-HisnDesktopRuntime)) {
        throw "The .NET 8 Desktop Runtime was not detected after installation."
    }
    exit 0
}
catch {
    Write-Error $_
    exit 1
}
finally {
    Remove-Item -LiteralPath $downloadPath -Force -ErrorAction SilentlyContinue
}
