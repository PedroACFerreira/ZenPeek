<#
.SYNOPSIS
Installs or removes ZenPeek (zpeek) for the current user on Windows.

.DESCRIPTION
Works in Windows PowerShell 5.1 and PowerShell 7. Administrator rights are not needed.

If zpeek.exe is next to this script (as in a release archive), that copy is installed.
Otherwise the release is downloaded from GitHub and checked against SHA256SUMS.

  irm https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.ps1 | iex

.PARAMETER Prefix
Install folder. Default: ZPEEK_INSTALL_DIR if set, otherwise %USERPROFILE%\.local\bin.

.PARAMETER Version
Release to install, such as 0.1.0. Default: latest.

.PARAMETER NoPath
Do not add the install folder to the user PATH.

.PARAMETER Uninstall
Remove zpeek.exe and the agent skill files it added. PATH is left unchanged.

.PARAMETER DryRun
Print what would happen without changing anything.

.EXAMPLE
.\scripts\install.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$Prefix = '',
    [string]$Version = 'latest',
    [switch]$NoPath,
    [switch]$Uninstall,
    [switch]$DryRun
)

& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $RepoSlug = 'PedroACFerreira/ZenPeek'

    function Test-Zpeek([string]$Path) {
        # Every zpeek build contains this sentence from its help text.
        $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($Path))
        $text.Contains('zero-scan X-ray for Parquet')
    }

    function Get-File([string]$Url, [string]$OutFile) {
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 120
        } catch {
            throw "could not download ${Url}: $($_.Exception.Message)"
        }
    }

    function Get-Release([string]$Scratch) {
        # Windows 11 on ARM runs this x86_64 build through emulation.
        $target = 'x86_64-pc-windows-msvc'
        [Net.ServicePointManager]::SecurityProtocol =
            [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$ReleaseUrl/SHA256SUMS" $sums
        $pattern = '^([0-9A-Fa-f]{64}) [ *](zenpeek-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.zip)$'
        $found = @([IO.File]::ReadAllLines($sums) | Where-Object { $_ -match $pattern })
        if ($found.Count -ne 1) { throw "this release has no archive for $target" }
        $null = $found[0] -match $pattern
        $want = $Matches[1]
        $name = $Matches[2]

        $zip = Join-Path $Scratch $name
        Write-Host "Downloading $name ..."
        Get-File "$ReleaseUrl/$name" $zip
        $got = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($got -ne $want) { throw "checksum mismatch for $name, nothing was installed" }
        Write-Host 'Checksum verified.'

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/]|:|(^|[\\/])\.\.([\\/]|$)') {
                    throw "$name contains an unsafe path"
                }
            }
        } finally {
            $archive.Dispose()
        }
        $out = Join-Path $Scratch 'out'
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        Join-Path (Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))) 'zpeek.exe'
    }

    function Add-UserPath([string]$Folder) {
        # Read the raw value so entries such as %USERPROFILE%\bin are not expanded and frozen.
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $raw = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            foreach ($item in $raw.Split(';')) {
                $full = [Environment]::ExpandEnvironmentVariables($item.Trim().Trim('"')).TrimEnd('\')
                if ($full -eq $Folder) { return }
            }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $new = $Folder
            if ($raw) { $new = $raw.TrimEnd(';') + ';' + $Folder }
            $key.SetValue('Path', $new, $kind)
        } finally {
            $key.Dispose()
        }
        # Setting any user variable tells running programs that the environment changed.
        [Environment]::SetEnvironmentVariable('ZPEEK_INSTALL_NOTIFY', $null, 'User')
        Write-Host "Added $Folder to your user PATH. Open a new terminal to use it everywhere."
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }

    if (-not $Prefix) { $Prefix = $env:ZPEEK_INSTALL_DIR }
    if (-not $Prefix) {
        if (-not $env:USERPROFILE) { throw 'USERPROFILE is not set; pass -Prefix' }
        $Prefix = Join-Path $env:USERPROFILE '.local\bin'
    }
    if ($Prefix -notmatch '^[A-Za-z]:[\\/]' -or $Prefix.Substring(2) -match '[;:"<>|*?]') {
        throw "invalid -Prefix '$Prefix' (use a full path such as C:\Tools\bin)"
    }
    $Prefix = [IO.Path]::GetFullPath($Prefix).TrimEnd('\')
    if ($Prefix.Length -le 2) { throw 'refusing to install into the root of a drive' }
    $dest = Join-Path $Prefix 'zpeek.exe'

    if (Test-Path -LiteralPath $dest) {
        if (-not (Test-Path -LiteralPath $dest -PathType Leaf) -or -not (Test-Zpeek $dest)) {
            throw "$dest exists and is not zpeek, leaving it alone"
        }
    } elseif ($Uninstall) {
        Write-Host "Nothing to remove: $dest does not exist."
        return
    }

    if ($Uninstall) {
        if ($DryRun) {
            Write-Host "[dry-run] $dest --unwire-agents"
            Write-Host "[dry-run] remove $dest"
            return
        }
        & $dest --unwire-agents | Out-Host
        Remove-Item -LiteralPath $dest -Force
        Write-Host "Removed $dest. The cache in %LOCALAPPDATA%\zpeek was kept and is safe to delete."
        return
    }

    $Version = $Version -replace '^v(?=\d)', ''
    if ($Version -eq 'latest') {
        $ReleaseUrl = "https://github.com/$RepoSlug/releases/latest/download"
    } elseif ($Version -match '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') {
        $ReleaseUrl = "https://github.com/$RepoSlug/releases/download/v$Version"
    } else {
        throw "invalid -Version '$Version' (use latest, or a version such as 0.1.0)"
    }

    $beside = ''
    if ($PSScriptRoot) { $beside = Join-Path $PSScriptRoot 'zpeek.exe' }
    $useBeside = $beside -and (Test-Path -LiteralPath $beside -PathType Leaf)

    if ($DryRun) {
        if ($useBeside) { Write-Host "[dry-run] use $beside" }
        else { Write-Host "[dry-run] download from $ReleaseUrl and verify against SHA256SUMS" }
        Write-Host "[dry-run] install $dest"
        if (-not $NoPath) { Write-Host "[dry-run] add $Prefix to your user PATH if it is missing" }
        return
    }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('zpeek-install-' + [guid]::NewGuid().ToString('N'))
    $staged = Join-Path $Prefix ('.zpeek-new-' + [guid]::NewGuid().ToString('N') + '.exe')
    try {
        $null = [IO.Directory]::CreateDirectory($scratch)
        if ($useBeside) { $source = $beside } else { $source = Get-Release $scratch }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or -not (Test-Zpeek $source)) {
            throw 'the download does not contain zpeek.exe'
        }

        $null = [IO.Directory]::CreateDirectory($Prefix)
        Copy-Item -LiteralPath $source -Destination $staged
        Unblock-File -LiteralPath $staged -ErrorAction SilentlyContinue
        $banner = "$(& $staged --version)"
        if ($LASTEXITCODE -ne 0 -or -not $banner) { throw 'zpeek.exe does not run on this computer' }
        try {
            Move-Item -LiteralPath $staged -Destination $dest -Force
        } catch {
            throw "could not replace $dest. Close any running zpeek and try again. ($($_.Exception.Message))"
        }
    } finally {
        foreach ($leftover in $staged, $scratch) {
            if (Test-Path -LiteralPath $leftover) {
                Remove-Item -LiteralPath $leftover -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Write-Host "Installed $banner to $dest"
    if (-not $NoPath) {
        Add-UserPath $Prefix
        if (@($env:Path.Split(';') | Where-Object { $_.TrimEnd('\') -eq $Prefix }).Count -eq 0) {
            $env:Path = "$env:Path;$Prefix"
        }
    }
    Write-Host 'Try: zpeek <file>    For coding agents: zpeek --audit-agents --fix'
}
