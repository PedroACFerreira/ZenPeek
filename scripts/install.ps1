<#
.SYNOPSIS
Installs or removes ZenPeek (zpeek) for the current user on Windows.

.DESCRIPTION
Supports Windows 10 and Windows Server 2016 or newer (x86_64 and ARM64) in Windows PowerShell 5.1 and PowerShell 7.
Administrator rights are not needed.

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

$VersionExplicit = $PSBoundParameters.ContainsKey('Version')
& {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $RepoSlug = 'PedroACFerreira/ZenPeek'
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072
    } catch {}

    function Test-Zpeek([string]$Path) {
        # Stream-scan binary for help marker without loading full file into memory.
        $needle = [Text.Encoding]::ASCII.GetBytes('zero-scan X-ray for Parquet')
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $buf = New-Object byte[] 65536
            $carry = 0
            while (($n = $stream.Read($buf, $carry, $buf.Length - $carry)) -gt 0) {
                $total = $carry + $n
                $lim = $total - $needle.Length
                for ($i = 0; $i -le $lim; $i++) {
                    if ($buf[$i] -eq $needle[0]) {
                        $ok = $true
                        for ($j = 1; $j -lt $needle.Length; $j++) {
                            if ($buf[$i + $j] -ne $needle[$j]) { $ok = $false; break }
                        }
                        if ($ok) { return $true }
                    }
                }
                if ($total -gt $needle.Length) {
                    $carry = $needle.Length - 1
                    [Array]::Copy($buf, $total - $carry, $buf, 0, $carry)
                } else {
                    $carry = $total
                }
            }
            return $false
        } finally {
            $stream.Dispose()
        }
    }

    function Get-Sha256Hex([string]$Path) {
        $sha = [Security.Cryptography.SHA256]::Create()
        $stream = [IO.File]::OpenRead($Path)
        try {
            ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
        } finally {
            $stream.Dispose()
            $sha.Dispose()
        }
    }

    function Test-UnsafeWinDir([string]$Dir) {
        if (-not $Dir -or $Dir -notmatch '^[A-Za-z]:[\\/]') { return $true }
        $full = [IO.Path]::GetFullPath($Dir).TrimEnd('\')
        if ($full.Length -le 2) { return $true }
        $afterDrive = $full.Substring(2)
        if ($afterDrive -match '^(?i)\\windows\\temp(\\|$)') { return $true }
        if ($env:SystemRoot) {
            $sys = [IO.Path]::GetFullPath($env:SystemRoot).TrimEnd('\')
            if ($full.Equals($sys, [StringComparison]::OrdinalIgnoreCase) -or
                $full.StartsWith("$sys\", [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    function Get-File([string]$Url, [string]$OutFile) {
        $curl = if ($env:SystemRoot) { "$env:SystemRoot\System32\curl.exe" } else { '' }
        if ($curl -and (Test-Path -LiteralPath $curl -PathType Leaf)) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $curlExit = 1
            try {
                & $curl '--proto' '=https' '--tlsv1.2' '-fsSL' '--connect-timeout' '15' '--max-time' '180' '-o' $OutFile '--' $Url 2>$null
                $curlExit = $LASTEXITCODE
            } catch {
                $curlExit = 1
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($curlExit -eq 0 -and (Test-Path -LiteralPath $OutFile -PathType Leaf)) { return }
        }
        try {
            Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec 120
        } catch {
            throw "could not download ${Url}: $($_.Exception.Message)"
        }
    }

    function Get-Release([string]$Scratch) {
        $arch = "$env:PROCESSOR_ARCHITEW6432"
        if (-not $arch) { $arch = "$env:PROCESSOR_ARCHITECTURE" }
        $targets = if ($arch -eq 'ARM64') {
            @('aarch64-pc-windows-msvc', 'x86_64-pc-windows-msvc')
        } else {
            @('x86_64-pc-windows-msvc')
        }

        $sums = Join-Path $Scratch 'SHA256SUMS'
        Get-File "$ReleaseUrl/SHA256SUMS" $sums
        $lines = [IO.File]::ReadAllLines($sums)
        $want = ''
        $name = ''
        foreach ($target in $targets) {
            $pattern = '^([0-9A-Fa-f]{64}) [ *](zenpeek-[0-9A-Za-z.+-]+-' + [regex]::Escape($target) + '\.zip)$'
            $found = @($lines | Where-Object { $_ -match $pattern })
            if ($found.Count -eq 1) {
                $null = $found[0] -match $pattern
                $want = $Matches[1].ToLowerInvariant()
                $name = $Matches[2]
                break
            }
        }
        if (-not $name) { throw "this release has no archive for $($targets -join ', ')" }

        $zip = Join-Path $Scratch $name
        Write-Host "Downloading $name ..."
        Get-File "$ReleaseUrl/$name" $zip
        $got = Get-Sha256Hex $zip
        if ($got -ne $want) { throw "checksum mismatch for $name, nothing was installed" }
        Write-Host 'Checksum verified.'

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if ($entry.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') {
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
    if (Test-UnsafeWinDir $Prefix) {
        throw "refusing unsafe install folder '$Prefix' (choose a user folder outside SystemRoot and Windows\Temp)"
    }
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
        $hadNoAuto = Test-Path Env:ZPEEK_NO_AUTO_UPDATE
        $prevNoAuto = $env:ZPEEK_NO_AUTO_UPDATE
        try {
            $env:ZPEEK_NO_AUTO_UPDATE = '1'
            & $dest --unwire-agents | Out-Host
        } finally {
            if ($hadNoAuto) {
                $env:ZPEEK_NO_AUTO_UPDATE = $prevNoAuto
            } else {
                Remove-Item Env:ZPEEK_NO_AUTO_UPDATE -ErrorAction SilentlyContinue
            }
        }
        try {
            Remove-Item -LiteralPath $dest -Force
        } catch {
            $old = Join-Path $Prefix ".zpeek.exe.old.$PID"
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            Move-Item -LiteralPath $dest -Destination $old -Force
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        }
        Write-Host "Removed $dest. The cache in %LOCALAPPDATA%\zpeek was kept and is safe to delete."
        return
    }

    if (-not $VersionExplicit -and $env:ZPEEK_VERSION) {
        $Version = $env:ZPEEK_VERSION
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
    $useBeside = (-not $VersionExplicit) -and (-not $env:ZPEEK_VERSION) -and $beside -and (Test-Path -LiteralPath $beside -PathType Leaf)

    if ($DryRun) {
        if ($useBeside) { Write-Host "[dry-run] use $beside" }
        else { Write-Host "[dry-run] download from $ReleaseUrl and verify against SHA256SUMS" }
        Write-Host "[dry-run] install $dest"
        if (-not $NoPath) { Write-Host "[dry-run] add $Prefix to your user PATH if it is missing" }
        return
    }

    $scratchRoot = ''
    $scratchCandidates = @()
    if ($env:LOCALAPPDATA) { $scratchCandidates += (Join-Path $env:LOCALAPPDATA 'zpeek\scratch') }
    if ($env:USERPROFILE) { $scratchCandidates += (Join-Path $env:USERPROFILE '.cache\zpeek') }
    $scratchCandidates += [IO.Path]::GetTempPath()
    foreach ($cand in $scratchCandidates) {
        if ($cand -and -not (Test-UnsafeWinDir $cand)) {
            $scratchRoot = [IO.Path]::GetFullPath($cand).TrimEnd('\')
            break
        }
    }
    if (-not $scratchRoot) { throw 'cannot resolve a safe scratch directory outside Windows\Temp' }
    $scratch = Join-Path $scratchRoot ('zpeek-install-' + [guid]::NewGuid().ToString('N'))
    $staged = Join-Path $Prefix ('.zpeek-new-' + [guid]::NewGuid().ToString('N') + '.exe')
    try {
        $null = [IO.Directory]::CreateDirectory($scratch)
        if ($useBeside) { $source = $beside } else { $source = Get-Release $scratch }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or -not (Test-Zpeek $source)) {
            throw 'the download does not contain zpeek.exe'
        }

        $null = [IO.Directory]::CreateDirectory($Prefix)
        Copy-Item -LiteralPath $source -Destination $staged
        if (Get-Command Unblock-File -ErrorAction SilentlyContinue) {
            Unblock-File -LiteralPath $staged -ErrorAction SilentlyContinue
        }
        $hadNoAuto = Test-Path Env:ZPEEK_NO_AUTO_UPDATE
        $prevNoAuto = $env:ZPEEK_NO_AUTO_UPDATE
        $verExit = 1
        try {
            $env:ZPEEK_NO_AUTO_UPDATE = '1'
            $banner = "$(& $staged --version)"
            $verExit = $LASTEXITCODE
        } finally {
            if ($hadNoAuto) {
                $env:ZPEEK_NO_AUTO_UPDATE = $prevNoAuto
            } else {
                Remove-Item Env:ZPEEK_NO_AUTO_UPDATE -ErrorAction SilentlyContinue
            }
        }
        if ($verExit -ne 0 -or -not $banner) { throw 'zpeek.exe does not run on this computer' }
        try {
            Move-Item -LiteralPath $staged -Destination $dest -Force
        } catch {
            $old = Join-Path $Prefix ".zpeek.exe.old.$PID"
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $dest) {
                Move-Item -LiteralPath $dest -Destination $old -Force
            }
            Move-Item -LiteralPath $staged -Destination $dest -Force
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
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
