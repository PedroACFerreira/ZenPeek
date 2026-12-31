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

    function Open-SharedRead([string]$Path) {
        $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
        for ($attempt = 0; ; $attempt++) {
            try {
                return [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
            } catch {
                if ($attempt -ge 2) { throw }
                Start-Sleep -Milliseconds 40
            }
        }
    }

    function Test-Zpeek([string]$Path) {
        # Stream-scan binary via 1:1 Latin-1 encoding without loading full file into memory.
        $marker = 'zero-scan X-ray for Parquet'
        $enc = [Text.Encoding]::GetEncoding(28591)
        $stream = Open-SharedRead $Path
        try {
            $buf = New-Object byte[] 65536
            $carry = 0
            while (($n = $stream.Read($buf, $carry, $buf.Length - $carry)) -gt 0) {
                $total = $carry + $n
                if ($enc.GetString($buf, 0, $total).IndexOf($marker, [StringComparison]::Ordinal) -ge 0) {
                    return $true
                }
                if ($total -gt $marker.Length) {
                    $carry = $marker.Length - 1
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
        $stream = Open-SharedRead $Path
        try {
            ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-', '').ToLowerInvariant()
        } finally {
            $stream.Dispose()
            $sha.Dispose()
        }
    }

    function Normalize-WinPath([string]$P) {
        if (-not $P) { return '' }
        $t = $P.Trim().Trim('"')
        if ($t -match '^\\\\\?\\UNC\\(.+)$') { $t = '\\' + $Matches[1] }
        elseif ($t -match '^\\\\\?\\([A-Za-z]:[\\/].*)$') { $t = $Matches[1] }
        return $t
    }

    function Test-UnsafeWinDir([string]$Dir) {
        $Dir = Normalize-WinPath $Dir
        if (-not $Dir -or $Dir -notmatch '^[A-Za-z]:[\\/]') { return $true }
        $full = [IO.Path]::GetFullPath($Dir).TrimEnd('\')
        if ($full.Length -le 2) { return $true }
        $afterDrive = $full.Substring(2)
        if ($afterDrive -match '^(?i)\\windows\\temp(\\|$)') { return $true }
        if ($env:SystemRoot) {
            $sys = [IO.Path]::GetFullPath((Normalize-WinPath $env:SystemRoot)).TrimEnd('\')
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

    function Get-NativeWinArch {
        $osArch = ''
        try {
            $osArch = [string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture
            if ($osArch -match '^(?i)Arm64$') { return 'ARM64' }
        } catch {}
        try {
            $regArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -Name 'PROCESSOR_ARCHITECTURE' -ErrorAction Stop).PROCESSOR_ARCHITECTURE
            if ($regArch) { return $regArch.ToUpperInvariant() }
        } catch {}
        $wow = "$env:PROCESSOR_ARCHITEW6432"
        if ($wow) { return $wow.ToUpperInvariant() }
        if ($osArch -match '^(?i)X64$') { return 'AMD64' }
        if ($osArch -match '^(?i)X86$') { return 'X86' }
        return "$env:PROCESSOR_ARCHITECTURE".ToUpperInvariant()
    }

    function Get-Release([string]$Scratch, [string]$NativeArch) {
        $targets = if ($NativeArch -eq 'ARM64') {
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
            $pattern = '^([0-9A-Fa-f]{64})\s+\*?(zenpeek-[0-9A-Za-z_.+-]+-' + [regex]::Escape($target) + '\.zip)\s*$'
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
        $out = [IO.Path]::GetFullPath((Join-Path $Scratch 'out'))
        $outPrefix = $out.TrimEnd('\') + '\'
        $archive = [IO.Compression.ZipFile]::OpenRead($zip)
        try {
            foreach ($entry in $archive.Entries) {
                if (($entry.FullName -match '^[\\/ ]|:|(^|[\\/])\s*\.\.\s*([\\/]|$)') -or
                    (-not [IO.Path]::GetFullPath([IO.Path]::Combine($outPrefix, $entry.FullName)).StartsWith($outPrefix, [StringComparison]::OrdinalIgnoreCase))) {
                    throw "$name contains an unsafe path"
                }
            }
        } finally {
            $archive.Dispose()
        }
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $out)
        Join-Path (Join-Path $out ([IO.Path]::GetFileNameWithoutExtension($name))) 'zpeek.exe'
    }

    function Add-UserPath([string]$Folder) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        try {
            $raw = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
            foreach ($item in "$raw".Split(';')) {
                $norm = Normalize-WinPath ([Environment]::ExpandEnvironmentVariables($item))
                if ($norm -and $norm.TrimEnd('\').Equals($Folder, [StringComparison]::OrdinalIgnoreCase)) { return }
            }
            $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
            if ($key.GetValueNames() -contains 'Path') { $kind = $key.GetValueKind('Path') }
            $new = $Folder
            if ($raw) { $new = $raw.TrimEnd(';') + ';' + $Folder }
            $key.SetValue('Path', $new, $kind)
        } finally {
            $key.Dispose()
        }
        Write-Host "Added $Folder to your user PATH. Open a new terminal to use it everywhere."
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'this installer is for Windows; use install.sh elsewhere' }
    $nativeArch = Get-NativeWinArch
    if ($nativeArch -eq 'X86' -or $nativeArch -eq 'I686') {
        throw '32-bit x86 (i686) Windows is not supported; ZenPeek requires 64-bit Windows 10 / Server 2016 or newer (x86_64 or ARM64)'
    }
    if ($nativeArch -ne 'ARM64' -and $nativeArch -ne 'AMD64') {
        throw "unsupported Windows architecture '$nativeArch' (expected AMD64 or ARM64)"
    }

    if (-not $Prefix) { $Prefix = $env:ZPEEK_INSTALL_DIR }
    if (-not $Prefix) {
        if (-not $env:USERPROFILE) { throw 'USERPROFILE is not set; pass -Prefix' }
        $Prefix = Join-Path $env:USERPROFILE '.local\bin'
    }
    $Prefix = Normalize-WinPath $Prefix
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
        if (-not $DryRun -and (Test-Path -LiteralPath $Prefix)) {
            Get-ChildItem -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue |
                Where-Object { -not $_.PSIsContainer -and ($_.Name -like 'zpeek.retire.*' -or $_.Name -like '.zpeek.exe.old.*' -or $_.Name -like '.zpeek.exe.retire.*') } |
                ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        }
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
            try {
                & $dest --unwire-agents | Out-Host
            } catch {
                Write-Warning "note: could not remove agent skill files: $($_.Exception.Message)"
            }
        } finally {
            if ($hadNoAuto) {
                $env:ZPEEK_NO_AUTO_UPDATE = $prevNoAuto
            } else {
                Remove-Item Env:ZPEEK_NO_AUTO_UPDATE -ErrorAction SilentlyContinue
            }
        }
        Get-ChildItem -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and ($_.Name -like 'zpeek.retire.*' -or $_.Name -like '.zpeek.exe.old.*' -or $_.Name -like '.zpeek.exe.retire.*') } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
        try {
            Remove-Item -LiteralPath $dest -Force -ErrorAction Stop
        } catch {
            $uid = [guid]::NewGuid().ToString('N')
            $old = Join-Path $Prefix ".zpeek.exe.old.$uid"
            Move-Item -LiteralPath $dest -Destination $old -Force
            Remove-Item -LiteralPath $old -Force -ErrorAction SilentlyContinue
        }
        $left = @(Get-ChildItem -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike 'zpeek.retire.*' -and $_.Name -notlike '.zpeek.exe.old.*' -and $_.Name -notlike '.zpeek.exe.retire.*' })
        if ($left.Count -eq 0) {
            Remove-Item -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue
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
        if ($useBeside) { $source = $beside } else { $source = Get-Release $scratch $nativeArch }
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
            Move-Item -LiteralPath $staged -Destination $dest -Force -ErrorAction Stop
        } catch {
            $oid = [guid]::NewGuid().ToString('N')
            $old = Join-Path $Prefix ".zpeek.exe.old.$oid"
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
        Get-ChildItem -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer -and ($_.Name -like 'zpeek.retire.*' -or $_.Name -like '.zpeek.exe.old.*' -or $_.Name -like '.zpeek.exe.retire.*') } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }

    Write-Host "Installed $banner to $dest"
    if (-not $NoPath) {
        Add-UserPath $Prefix
        $curPath = "$env:Path"
        if (@($curPath.Split(';') | Where-Object { $_ -and (Normalize-WinPath $_).TrimEnd('\').Equals($Prefix, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
            $env:Path = if ($curPath) { "$curPath;$Prefix" } else { $Prefix }
        }
    }
    Write-Host 'Try: zpeek <file>    For coding agents: zpeek --audit-agents --fix'
}
