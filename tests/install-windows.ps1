param([Parameter(Mandatory)][string] $Binary)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$source = (Get-Item -LiteralPath $Binary).FullName
$artifact = Split-Path -Leaf $source
$install = Join-Path $repo 'install.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ('rustscope-installer-test-' + [Guid]::NewGuid().ToString('N'))
$oldLocal = $env:LOCALAPPDATA
$oldProcessPath = $env:Path
$registry = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$oldPath = $registry.GetValue('Path', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
$oldKind = if ($null -ne $oldPath) { $registry.GetValueKind('Path') }
$env:LOCALAPPDATA = Join-Path $work 'user'
$root = Join-Path $env:LOCALAPPDATA 'RustScope'
$binDir = Join-Path $root 'bin'
$destination = Join-Path $binDir 'rustscope.exe'
$mockRelease = Join-Path $work 'assets'
$requests = [Collections.Generic.List[string]]::new()

function Assert($Condition, [string] $Message) {
    if (-not $Condition) { throw $Message }
}

function Invoke-WebRequest {
    param([switch] $UseBasicParsing, [string] $Uri, [string] $OutFile, [int] $TimeoutSec)
    Assert ($Uri.StartsWith('https://github.com/Phatcharaphon-Hemnon/RustScope/releases/')) 'Unexpected download host'
    $name = ($Uri -split '/')[-1]
    Assert ($name -ceq $artifact -or $name -ceq "$artifact.sha256") "Unexpected artifact $name"
    $requests.Add($Uri)
    Copy-Item -LiteralPath (Join-Path $mockRelease $name) -Destination $OutFile
}

function Invoke-FreshCmd([string] $Command) {
    $env:Path = @([Environment]::GetEnvironmentVariable('Path', 'Machine'),
        [Environment]::GetEnvironmentVariable('Path', 'User')) -join ';'
    & cmd.exe /d /c $Command
    Assert ($LASTEXITCODE -eq 0) "New CMD failed $Command"
}

function New-MockChecksum {
    $checksum = (Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash.ToLowerInvariant()
    "$checksum  $artifact" | Set-Content -LiteralPath "$asset.sha256" -Encoding ascii
}

try {
    [IO.Directory]::CreateDirectory($mockRelease) | Out-Null
    [IO.Directory]::CreateDirectory((Join-Path $root 'accounts')) | Out-Null
    $state = @('rustscope.sqlite', 'rustscope.sqlite.key', 'accounts\example') | ForEach-Object {
        $path = Join-Path $root $_
        "Keep $_" | Set-Content -LiteralPath $path -Encoding ascii
        Get-FileHash -LiteralPath $path
    }
    $asset = Join-Path $mockRelease $artifact
    Copy-Item -LiteralPath $source -Destination $asset
    New-MockChecksum
    $originalHash = (Get-FileHash -LiteralPath $source).Hash
    & (Join-Path $repo 'install.cmd') -Help
    Assert ($LASTEXITCODE -eq 0) 'CMD installer did not launch Windows PowerShell'
    & $install -NoPath
    Assert ((Get-FileHash -LiteralPath $destination).Hash -eq $originalHash) 'Fresh install published wrong binary'
    Assert ($registry.GetValue('Path') -notlike "*$binDir*") '-NoPath still changed the user PATH'

    $rawPath = '%LOCALAPPDATA%\manual-tools'
    $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
    $rawOptions = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    $manualPath = "$binDir\;$rawPath"
    $registry.SetValue('Path', $manualPath, $kind)
    & $install
    & (Join-Path $repo 'uninstall.ps1')
    Assert ($registry.GetValue('Path', '', $rawOptions) -ceq $manualPath) 'Uninstall removed a user-managed PATH entry'
    $registry.SetValue('Path', $rawPath, $kind)

    & $install
    & $install
    $entries = ([string] $registry.GetValue('Path')).Split(';')
    Assert (@($entries | Where-Object { $_ -eq $binDir }).Count -eq 1) 'User PATH is missing the install directory or has duplicates'
    Assert ($registry.GetValueKind('Path') -eq $kind) 'Install changed the registry type of the user PATH'
    Assert ($registry.GetValue('Path', '', $rawOptions) -ceq "$binDir;$rawPath") 'Install rewrote the existing expandable PATH'
    Invoke-FreshCmd 'rustscope --version && rustscope --help >nul'

    $stream = [IO.File]::Open($asset, [IO.FileMode]::Append)
    try { $stream.WriteByte(33) } finally { $stream.Dispose() }
    $caught = $false
    try { & $install -NoPath } catch { $caught = $_.Exception.Message -like '*SHA-256 verification failed*' }
    Assert $caught 'Installer did not reject a bad checksum'
    Assert ((Get-FileHash -LiteralPath $destination).Hash -eq $originalHash) 'Bad upgrade replaced the existing binary'

    New-MockChecksum
    Rename-Item -LiteralPath "$asset.sha256" -NewName 'checksum-held'
    $caught = $false
    try { & $install -NoPath } catch { $caught = $true }
    Assert $caught 'Installer used a download without a checksum'
    Assert ((Get-FileHash -LiteralPath $destination).Hash -eq $originalHash) 'Incomplete download replaced the existing binary'
    Rename-Item -LiteralPath (Join-Path $mockRelease 'checksum-held') -NewName "$artifact.sha256"

    & $install -NoPath -Version v9.0.0
    Assert ((Get-FileHash -LiteralPath $destination).Hash -eq (Get-FileHash -LiteralPath $asset).Hash) 'Upgrade did not replace the binary'
    Assert (@($requests | Where-Object { $_ -like '*/releases/download/v9.0.0/*' }).Count -eq 2) 'Pinned release download was not used'
    Assert (@(Get-ChildItem -LiteralPath $binDir -Filter '.rustscope-install-*' -Force).Count -eq 0) 'Unexpected files left in staging'

    & (Join-Path $repo 'uninstall.cmd')
    Assert ($LASTEXITCODE -eq 0) 'CMD uninstaller failed'
    & (Join-Path $repo 'uninstall.ps1')
    Assert (-not (Test-Path -LiteralPath $destination)) 'Uninstall left the executable'
    Assert ($registry.GetValue('Path', '', $rawOptions) -ceq $rawPath) 'Uninstall left the managed entry or rewrote a user PATH entry'
    foreach ($file in $state) {
        Assert ((Get-FileHash -LiteralPath $file.Path).Hash -eq $file.Hash) "Uninstall modified application data $($file.Path)"
    }
    Write-Output "Passed Windows installer integration for $artifact."
}
finally {
    if ($null -eq $oldPath) { $registry.DeleteValue('Path', $false) }
    else { $registry.SetValue('Path', $oldPath, $oldKind) }
    $registry.Dispose()
    $env:LOCALAPPDATA = $oldLocal
    $env:Path = $oldProcessPath
    if ([IO.Directory]::Exists($work)) { [IO.Directory]::Delete($work, $true) }
}
