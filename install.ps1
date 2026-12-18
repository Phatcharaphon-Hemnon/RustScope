[CmdletBinding()]
param(
    [ValidatePattern('^v[0-9][A-Za-z0-9._-]*$')]
    [string] $Version,
    [switch] $NoPath,
    [switch] $Uninstall,
    [switch] $Help
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($Help) {
    Write-Output 'Usage: install.cmd [-Version TAG] [-NoPath]'
    Write-Output '       .\install.ps1 [-Version TAG] [-NoPath]'
    Write-Output '       uninstall.cmd or .\uninstall.ps1'
    return
}
if ($env:OS -ne 'Windows_NT' -or -not $env:LOCALAPPDATA) {
    throw 'RustScope requires Windows and a local user application directory.'
}

$binDir = Join-Path $env:LOCALAPPDATA 'RustScope\bin'
$destination = Join-Path $binDir 'rustscope.exe'
$pathMarker = Join-Path $binDir '.rustscope-path-managed'

function Test-InstallPath([string] $Entry) {
    if (-not $Entry) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Entry.Trim().Trim('"')).TrimEnd('\', '/')
    return [string]::Equals($expanded, $binDir.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase)
}

function Send-EnvironmentChange {
    try {
        if (-not ('RustScopeInstaller.EnvironmentChange' -as [type])) {
            Add-Type -Namespace RustScopeInstaller -Name EnvironmentChange -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
private static extern System.IntPtr SendMessageTimeout(
    System.IntPtr window, uint message, System.UIntPtr wParam, string lParam,
    uint flags, uint timeout, out System.UIntPtr result);
public static void Notify() {
    System.UIntPtr result;
    SendMessageTimeout(new System.IntPtr(0xffff), 0x001a, System.UIntPtr.Zero,
        "Environment", 2, 1000, out result);
}
'@
        }
        [RustScopeInstaller.EnvironmentChange]::Notify()
    }
    catch {
        Write-Warning 'PATH was saved. Sign out and back in if new terminals do not see it.'
    }
}

function Update-UserPath([bool] $Remove) {
    $registry = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    $changed = $false
    try {
        $raw = [string] $registry.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $entries = if ($raw) { $raw.Split(';') }
        $present = @($entries | Where-Object { Test-InstallPath $_ }).Count -gt 0
        if ($Remove -and (Test-Path -LiteralPath $pathMarker -PathType Leaf)) {
            if ($entries -ccontains $binDir) {
                $raw = ($entries | Where-Object { $_ -cne $binDir }) -join ';'
                $changed = $true
            }
        }
        elseif (-not $Remove -and -not $present) {
            $raw = if ($raw) { $binDir + ';' + $raw } else { $binDir }
            $changed = $true
            # Write the marker first so an interrupted installation remains uninstallable.
            [IO.File]::WriteAllText($pathMarker, '')
        }
        if ($changed) {
            $kind = if ($registry.GetValueNames() -contains 'Path') { $registry.GetValueKind('Path') }
                else { [Microsoft.Win32.RegistryValueKind]::ExpandString }
            $registry.SetValue('Path', $raw, $kind)
        }
        if ($Remove -and (Test-Path -LiteralPath $pathMarker -PathType Leaf)) {
            Remove-Item -LiteralPath $pathMarker -Force
        }
    }
    finally {
        $registry.Dispose()
    }

    if ($Remove -and $changed) {
        $env:Path = ($env:Path.Split(';') | Where-Object { $_ -cne $binDir }) -join ';'
    }
    elseif (-not $Remove -and -not (@($env:Path.Split(';') | Where-Object { Test-InstallPath $_ }).Count)) {
        $env:Path = $binDir + ';' + $env:Path
    }
    if ($changed) { Send-EnvironmentChange }
}

if ($Uninstall) {
    if (Test-Path -LiteralPath $destination -PathType Leaf) {
        Remove-Item -LiteralPath $destination -Force
    }
    if (Test-Path -LiteralPath $pathMarker -PathType Leaf) { Update-UserPath $true }
    Write-Output "Uninstalled $destination. Application data was kept."
    return
}

# Query the physical CPU even when 32-bit or emulated PowerShell launched the installer.
$cpu = Get-CimInstance -ClassName Win32_Processor -Property Architecture | Select-Object -First 1
$arch = switch ($cpu.Architecture) {
    9 { 'x64' }
    12 { 'arm64' }
    default { throw 'Supported Windows architectures are x64 and ARM64.' }
}
$artifact = "rustscope-windows-$arch.exe"
$release = 'https://github.com/Phatcharaphon-Hemnon/RustScope/releases'
$release = if ($Version) { "$release/download/$Version" } else { "$release/latest/download" }

[IO.Directory]::CreateDirectory($binDir) | Out-Null
$temporary = Join-Path $binDir ('.rustscope-install-' + [Guid]::NewGuid().ToString('N') + '.exe')
$checksum = "$temporary.sha256"
$protocol = [Net.ServicePointManager]::SecurityProtocol
try {
    [Net.ServicePointManager]::SecurityProtocol = $protocol -bor [Net.SecurityProtocolType]::Tls12
    Invoke-WebRequest -UseBasicParsing -Uri "$release/$artifact" -OutFile $temporary -TimeoutSec 180
    Invoke-WebRequest -UseBasicParsing -Uri "$release/$artifact.sha256" -OutFile $checksum -TimeoutSec 60
    $line = Get-Content -LiteralPath $checksum -TotalCount 1
    if ($line -cnotmatch '^([0-9a-f]{64})\s+(\S+)$' -or $Matches[2] -cne $artifact) {
        throw 'Invalid release checksum file.'
    }
    $expected = $Matches[1]
    $actual = (Get-FileHash -LiteralPath $temporary -Algorithm SHA256).Hash
    if ($actual -ine $expected) {
        throw 'SHA-256 verification failed. The installed executable was kept.'
    }
    & $temporary --version
    if ($LASTEXITCODE -ne 0) { throw 'This executable cannot run on your system.' }
    & $temporary --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The executable did not pass its help check.' }
    if ([IO.File]::Exists($destination)) {
        try { [IO.File]::Replace($temporary, $destination, [NullString]::Value) }
        catch { throw 'Could not replace RustScope. Close running RustScope processes and try again.' }
    }
    else {
        [IO.File]::Move($temporary, $destination)
    }
}
finally {
    [Net.ServicePointManager]::SecurityProtocol = $protocol
    foreach ($file in @($temporary, $checksum)) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
}

Write-Output "Installed $destination."
if (-not $NoPath) {
    Update-UserPath $false
    $selected = Get-Command rustscope -ErrorAction SilentlyContinue
    if ($selected -and $selected.Source -ne $destination) {
        Write-Warning 'Another RustScope command takes precedence. Use the installed path or adjust PATH order.'
    }
    Write-Output 'Open a new terminal from the Start menu and run rustscope --version.'
}
