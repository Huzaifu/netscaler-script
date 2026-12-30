<#
NetScaler pre-upgrade disk cleanup.

Checks /var and /flash on each appliance, then frees space in /var:
  /var/nsinstall      old build folders and .tgz installer files
  /var/log            old rotated logs (current logs are never touched)
  /var/ns_sys_backup  makes a fresh backup first, then removes the older ones
  /var/nslog          old newnslog performance archives, keeping the newest ones
                      (the current newnslog log is never touched)
checks again and reports PASS or FAIL. Never starts an upgrade.

Audit log retention: before an old log in /var/log or an old archive in /var/nslog is
deleted, it is copied to the log archive share and checked (size + SHA-256). A file that
cannot be copied is NOT deleted; it stays on the appliance and is named in the report.
Files over 32 MB (the NITRO download limit, e.g. /var/nslog archives) are copied over SSH
(port 22): with WinSCP and the same appliance password (preferred, no key needed), or with
the scp.exe built into Windows and an SSH key (-SshKey). Without either, those files are
kept on the appliance. See the comments above Find-WinScp.
    Prod  \\10.150.150.241\AdminRepository\NETSCALER\Logs   (appliances 10.150.x.x)
    Dev   \\10.9.210.241\SoftwareRepository\NetScaler\Logs   (appliances 10.9.x.x)
Layout on the share:  <appliance IP>\<yyyy>\<yyyy-MM-dd>\var_log | var_nslog\<file>
                      plus manifest.csv (file, size, SHA-256, original time) per day.
A real run then removes day folders older than the retention period (default 365 days,
counted from the day the logs were archived) and records each removal in
retention-purge.log at the top of the share. Nothing else on the share is touched.
    -ArchiveRoot auto|<folder>   auto = pick Prod or Dev from the appliance IP (default)
    -RetentionDays n             days to keep archived logs, 365 or more (default 365)
    -NoArchive                   do not copy logs first (logs are then deleted unarchived)

Runs on the PowerShell built into Windows (5.1) and on PowerShell 7.
Opens a settings window by default. For scripted use (GitLab, scheduled tasks):
    .\NetScalerCleanup.ps1 -Cli                                   test run, deletes nothing
    .\NetScalerCleanup.ps1 -Cli -Real                             real run
    .\NetScalerCleanup.ps1 -Cli -Appliances 10.9.210.114,10.9.210.119
Other settings come from NetScalerCleanup.settings.json (or -SettingsPath).
The password is read from the NS_PASSWORD environment variable, or asked for.
    .\NetScalerCleanup.ps1 -Cli -NslogKeep 8                    keep only the newest 8 nslog archives
Every setting can also be given on the command line, so a pipeline needs no settings file:
    -Appliances a,b  -Username  -NslogKeep n  -KeepRunningBuild  -NoLogs  -NoBackup  -NoNslog
    -BackupLevel full|basic  -MinVarMB n  -MinFlashMB n  -ReportDir <folder>
    -TargetBuild 14.1-73.58   stop if an appliance already runs this build or newer (exit 3),
                              so a pipeline never cleans or upgrades an appliance twice
Leftover upgrade folders: /var/tmp/nsbuild<number> folders that an earlier upgrade
left behind (often about 2 GB) are removed when the build inside is the running build
or older, and the folder has not changed for 2 days. Anything else is kept. -NoTmpBuilds
turns this off.
Exit codes: 0 = every appliance PASS, 1 = an ERROR, 2 = bad settings,
            3 = an appliance already runs the target build (nothing was cleaned on it),
            4 = cleaned without errors, but /var or /flash is still below the minimum.
#>
[CmdletBinding()]
param(
    [switch]$Cli,
    [switch]$Real,
    [string]$Username,
    [string]$SettingsPath,
    [string[]]$Appliances,
    [int]$NslogKeep = -1,
    [switch]$KeepRunningBuild,
    [switch]$NoLogs,
    [switch]$CleanLogs,
    [switch]$NoBackup,
    [switch]$ReplaceBackup,
    [switch]$NoNslog,
    [switch]$NoTmpBuilds,
    [string]$SshKey,
    [string]$WinScpPath,
    [string]$SshHostKey,
    [ValidateSet('', 'full', 'basic')][string]$BackupLevel = '',
    [int]$MinVarMB = -1,
    [int]$MinFlashMB = -1,
    [string]$ReportDir,
    [string]$TargetBuild,
    [string]$ArchiveRoot,
    [int]$RetentionDays = -1,
    [switch]$NoArchive
)

$ErrorActionPreference = 'Stop'

if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Host "PowerShell on this PC runs in restricted mode ($($ExecutionContext.SessionState.LanguageMode))."
    Write-Host "The tool needs normal mode. Please ask IT to allow this script."
    exit 1
}

$Root = $PSScriptRoot
if (-not $SettingsPath) { $SettingsPath = Join-Path $Root 'NetScalerCleanup.settings.json' }
if (-not $ReportDir) { $ReportDir = Join-Path $Root 'reports' }

# appliances use self-signed certificates; accept them for these calls only
if (-not ('NsTls' -as [type])) {
    Add-Type -TypeDefinition @"
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class NsTls {
    static bool Accept(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }
    public static readonly RemoteCertificateValidationCallback Callback = Accept;
}
"@
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

# keeps the window responsive during long steps; replaced when the GUI starts
$script:Pump = { }

# ---------------------------------------------------------------- settings

function Get-DefaultSettings {
    [ordered]@{
        appliances         = @()
        username           = 'nsroot'
        protocol           = 'auto'
        cleanup_folders    = @('/var/nsinstall')
        keep_running_build = $false
        clean_logs         = $false   # /var/log rotated .gz logs stay on the appliance unless -CleanLogs
        clean_nslog        = $true
        clean_tmp_builds   = $true
        nslog_keep         = 10
        replace_backup     = $false   # /var/ns_sys_backup is left alone unless -ReplaceBackup
        backup_level       = 'full'
        keep_builds        = @()
        always_keep        = @('adc.version', 'installns_state*')
        minimum_var_mb     = 7168
        minimum_flash_mb   = 200
        archive_logs       = $true
        archive_root       = 'auto'
        retention_days     = 365
        ssh_key            = ''
        winscp_path        = ''
        ssh_hostkey        = ''
    }
}

# audit log shares; 'auto' picks one by the appliance's address
$script:ArchiveShares = [ordered]@{
    '10.150.' = '\\10.150.150.241\AdminRepository\NETSCALER\Logs'   # Prod
    '10.9.'   = '\\10.9.210.241\SoftwareRepository\NetScaler\Logs'  # Dev
}
$script:MinRetentionDays = 365

function Read-Settings {
    $s = Get-DefaultSettings
    if (Test-Path $SettingsPath) {
        $saved = Get-Content $SettingsPath -Raw | ConvertFrom-Json
        foreach ($p in $saved.PSObject.Properties) { $s[$p.Name] = $p.Value }
    }
    $s.backup_level = if ("$($s.backup_level)" -match '^\s*basic\s*$') { 'basic' } else { 'full' }
    $keep = 10
    if (-not [int]::TryParse("$($s.nslog_keep)", [ref]$keep)) { $keep = 10 }
    $s.nslog_keep = [math]::Max(3, $keep)
    foreach ($k in 'appliances', 'cleanup_folders', 'keep_builds', 'always_keep') {
        $s[$k] = @($s[$k] | Where-Object { $_ -and "$_".Trim() } | ForEach-Object { "$_".Trim() })
    }
    $s.archive_root = "$($s.archive_root)".Trim()
    if (-not $s.archive_root) { $s.archive_root = 'auto' }
    $days = 365
    if (-not [int]::TryParse("$($s.retention_days)", [ref]$days)) { $days = 365 }
    $s.retention_days = $days
    $s.archive_logs = [bool]$s.archive_logs
    $s
}

function Save-Settings($s) {
    # the password is never written to disk
    $s | ConvertTo-Json -Depth 4 | Set-Content -Path $SettingsPath -Encoding UTF8
}

function Test-Settings($s) {
    if ($s.appliances.Count -eq 0) { return 'Add at least one appliance IP.' }
    if ($s.cleanup_folders.Count -eq 0) { return 'Add at least one folder to clean.' }
    foreach ($f in $s.cleanup_folders) {
        # hard limit: only subfolders of /var are ever touched
        if (-not $f.StartsWith('/var/') -or $f.TrimEnd('/') -eq '/var') {
            return "Folder '$f' is not allowed. Only subfolders of /var can be cleaned."
        }
    }
    if ($s.archive_logs) {
        if ([int]$s.retention_days -lt $script:MinRetentionDays) {
            return "Log retention must be at least $($script:MinRetentionDays) days (audit requirement)."
        }
        if ($s.archive_root -ne 'auto' -and $s.archive_root -notmatch '^(\\\\[^\\]+\\[^\\]+|[A-Za-z]:\\)') {
            return "Log archive folder '$($s.archive_root)' must be a share (\\server\share\...) or a drive path, or 'auto'."
        }
    }
    $null
}

# ---------------------------------------------------------------- NITRO

function Invoke-Nitro($S, [string]$Method, [string]$Path, $Body, [int]$TimeoutMs = 60000) {
    try {
        $req = [System.Net.WebRequest]::Create($S.Base + $Path)
        $req.Method = $Method
        $req.Proxy = $null          # internal NSIPs are reached directly, never via a web proxy
        $req.Accept = 'application/json'
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        if ($S.Protocol -eq 'https') { $req.ServerCertificateValidationCallback = [NsTls]::Callback }
        if ($S.Token) { $req.Headers.Add('Cookie', "NITRO_AUTH_TOKEN=$($S.Token)") }
        if ($null -ne $Body) {
            $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 6 -Compress))
            $req.ContentType = 'application/json'
            $req.ContentLength = $bytes.Length
            $stream = $req.GetRequestStream()
            $stream.Write($bytes, 0, $bytes.Length)
            $stream.Close()
        }
        $resp = $req.GetResponse()
    }
    catch {
        $e = $_.Exception
        while ($e -and -not ($e -is [System.Net.WebException]) -and $e.InnerException) { $e = $e.InnerException }
        if ($e -is [System.Net.WebException] -and $e.Response) {
            $raw = (New-Object IO.StreamReader($e.Response.GetResponseStream())).ReadToEnd()
            $code = [int]$e.Response.StatusCode
            $msg = $raw
            try {
                $j = $raw | ConvertFrom-Json
                if ($j.message) { $msg = $j.message }
                if ($j.errorcode) { $msg = "[$($j.errorcode)] $msg" }
            } catch { }
            throw "$Method $Path failed ($code): $msg"
        }
        throw "cannot reach $($S.Host): $($e.Message)"
    }
    $reader = New-Object IO.StreamReader($resp.GetResponseStream())
    $raw = $reader.ReadToEnd()
    $reader.Close()
    $resp.Close()
    if (-not $raw.Trim()) { return [pscustomobject]@{} }
    $data = $raw | ConvertFrom-Json
    if ($data.errorcode -and $data.errorcode -ne 0) { throw "$Method $Path : $($data.message)" }
    $data
}

function Connect-NetScaler($NsHost, $Protocol, $User, $Pass) {
    $S = @{ Host = $NsHost; Protocol = $Protocol; Base = "${Protocol}://$NsHost/nitro/v1"; Token = $null }
    try {
        $r = Invoke-Nitro $S POST '/config/login' @{ login = @{ username = $User; password = $Pass; timeout = 900 } }
    }
    catch {
        if ("$_" -match '3816|factor') {
            throw 'this account needs a second login factor (2FA); use an account that logs in with a password only'
        }
        throw
    }
    if (-not $r.sessionid) { throw 'login returned no session id' }
    $S.Token = $r.sessionid
    $S
}

function Disconnect-NetScaler($S) {
    if (-not $S -or -not $S.Token) { return }
    try { Invoke-Nitro $S POST '/config/logout' @{ logout = @{} } | Out-Null } catch { }
    $S.Token = $null
}

function Get-RunningBuild($S) {
    $r = Invoke-Nitro $S GET '/config/nsversion'
    $text = "$(@($r.nsversion)[0].version)"
    if ($text -match 'NS(\d+\.\d+):\s*Build\s*(\d+\.\d+)') { return @("$($Matches[1])-$($Matches[2])", $text) }
    @($null, $text)
}

function Get-HaState($S) {
    try { $r = Invoke-Nitro $S GET '/config/hanode' } catch { return 'Unknown' }
    $nodes = @($r.hanode | Where-Object { $_ })
    if ($nodes.Count -eq 0) { return 'Standalone' }
    $local = $nodes | Where-Object { "$($_.id)" -eq '0' } | Select-Object -First 1
    if ($local -and $local.state) { return "$($local.state)" }
    'Standalone'
}

function Get-DiskSpace($S) {
    $sys = (Invoke-Nitro $S GET '/stat/system').system
    function Pick($names) {
        foreach ($n in $names) {
            $v = $sys.$n
            if ($null -ne $v -and "$v" -ne '') { return [double]$v }
        }
        $null
    }
    $space = @{
        FlashFree = Pick @('disk0avail', 'disk0_free')
        VarFree   = Pick @('disk1avail', 'disk1_free')
    }
    if ($null -eq $space.VarFree -or $null -eq $space.FlashFree) {
        # fail loudly rather than report 0 MB; the names tell us what to map
        $names = ($sys.PSObject.Properties.Name | Where-Object { $_ -like '*disk*' }) -join ', '
        throw "disk space fields not found in stat/system, got: $names"
    }
    $space
}

function ConvertTo-NsTime($Text) {
    # NITRO gives file times as text, e.g. "Mon Nov  9 06:48:12 2026"; null when it cannot be read
    $t = ("$Text" -replace '\s+', ' ').Trim()
    if (-not $t) { return $null }
    $formats = @('ddd MMM d HH:mm:ss yyyy', 'MMM d HH:mm:ss yyyy', 'yyyy-MM-dd HH:mm:ss', 'yyyy-MM-ddTHH:mm:ss', 'ddd MMM d HH:mm:ss zzz yyyy')
    foreach ($f in $formats) {
        $d = [datetime]::MinValue
        if ([datetime]::TryParseExact($t, $f, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AllowWhiteSpaces, [ref]$d)) { return $d }
    }
    $n = 0L
    if ([long]::TryParse($t, [ref]$n) -and $n -gt 0) { return [DateTimeOffset]::FromUnixTimeSeconds($n).UtcDateTime }
    $null
}

function Get-NsFiles($S, $Location) {
    try { $r = Invoke-Nitro $S GET ('/config/systemfile?args=filelocation:' + [Uri]::EscapeDataString($Location)) }
    catch {
        if ("$_" -match 'No such|not exist') { return @() }
        throw
    }
    $out = @()
    foreach ($f in @($r.systemfile)) {
        if (-not $f -or -not $f.filename) { continue }
        $out += [pscustomobject]@{
            Name  = "$($f.filename)"
            IsDir = ((@($f.filemode) -join ',') -match 'DIRECTORY')
            Size  = [double]$f.filesize
            Time  = ConvertTo-NsTime "$($f.filemodifiedtime)"
        }
    }
    $out
}

function Join-NsPath($Location, $Name) { "$($Location.TrimEnd('/'))/$Name" }

function Get-NsDirSize($S, $Location) {
    $total = 0
    foreach ($f in Get-NsFiles $S $Location) {
        if ($f.IsDir) { $total += Get-NsDirSize $S (Join-NsPath $Location $f.Name) } else { $total += $f.Size }
    }
    $total
}

function Remove-NsFile($S, $Location, $Name) {
    $loc = [Uri]::EscapeDataString($Location)
    $n = [Uri]::EscapeDataString($Name)
    try {
        # documented form: /config/systemfile/<name>?args=filelocation:<path>
        Invoke-Nitro $S DELETE "/config/systemfile/$($n)?args=filelocation:$loc" | Out-Null
    }
    catch {
        $first = "$_"
        try { Invoke-Nitro $S DELETE "/config/systemfile?args=filename:$n,filelocation:$loc" | Out-Null }
        catch { throw $first }
    }
}

function Remove-NsDir($S, $Location, $Name) {
    try { Remove-NsFile $S $Location $Name; return } catch { }
    # some builds refuse a non-empty folder: empty it, then remove it
    $path = Join-NsPath $Location $Name
    foreach ($f in Get-NsFiles $S $path) {
        if ($f.IsDir) { Remove-NsDir $S $path $f.Name } else { Remove-NsFile $S $path $f.Name }
    }
    Remove-NsFile $S $Location $Name
}

# ---------------------------------------------------------------- audit log archive

# NetScaler 13.1-56 and later refuse NITRO downloads over 32 MB (errorcode 283)
$script:NitroDownloadLimit = 32MB

function Resolve-ArchiveRoot($Settings, $NsHost) {
    $root = "$($Settings.archive_root)".Trim()
    if ($root -and $root -ne 'auto') { return $root.TrimEnd('\') }
    foreach ($prefix in $script:ArchiveShares.Keys) {
        if ("$NsHost".StartsWith($prefix)) { return $script:ArchiveShares[$prefix] }
    }
    $null
}

function Test-ArchiveWritable($Root) {
    # returns nothing when the share can be written to, otherwise the reason
    $who = "$([Environment]::UserDomainName)\$([Environment]::UserName)"
    try {
        if (-not (Test-Path -LiteralPath $Root -PathType Container)) {
            # Test-Path says only "no"; find out why, so the fix is obvious
            $why = $null
            if ($Root -match '^\\\\([^\\]+)\\') {
                $server = $Matches[1]
                $c = New-Object Net.Sockets.TcpClient
                try { $open = $c.ConnectAsync($server, 445).Wait(5000) } catch { $open = $false } finally { $c.Close() }
                if (-not $open) { $why = "port 445 (SMB) on $server cannot be reached from $([Environment]::MachineName); firewall or routing" }
            }
            if (-not $why) {
                try { [void][IO.Directory]::GetFileSystemEntries($Root); $why = 'path exists but is not a folder' }
                catch { $why = $_.Exception.InnerException.Message; if (-not $why) { $why = $_.Exception.Message } }
            }
            return "cannot open $Root as $($who): $why"
        }
        $probe = Join-Path $Root ('.write-test-' + [guid]::NewGuid().ToString('N') + '.tmp')
        Set-Content -LiteralPath $probe -Value 'write test' -Encoding ASCII -ErrorAction Stop
        Remove-Item -LiteralPath $probe -Force -ErrorAction Stop
        $null
    }
    catch { "cannot write to $($Root) as $($who): $($_.Exception.Message)" }
}

function Get-ArchiveDayFolder($Root, $NsHost, [datetime]$Day) {
    Join-Path (Join-Path (Join-Path $Root $NsHost) $Day.ToString('yyyy')) $Day.ToString('yyyy-MM-dd')
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash($Bytes))) -replace '-', '' }
    finally { $sha.Dispose() }
}

# Files over the NITRO limit (32 MB) are copied over SSH (SFTP, port 22):
#  1) WinSCP (WinSCP.com), with the same appliance password as NITRO - no SSH key needed.
#     Found in C:\ or D:\ "Program Files (x86)\WinSCP" / "Program Files\WinSCP", or -WinScpPath.
#     The appliance's SSH host key must be known to WinSCP for the account that runs the
#     script: connect once with the WinSCP window to each NetScaler and accept the key, or
#     give -SshHostKey (fingerprint, or * to accept any key - not recommended).
#  2) otherwise scp.exe built into Windows with an SSH key (-SshKey, default
#     %USERPROFILE%\.ssh\netscaler_archive, public key in /nsconfig/ssh/authorized_keys).
# Without either, files over 32 MB are kept on the appliance.
function Get-SshKeyPath($Settings) {
    $k = "$($Settings.ssh_key)".Trim()
    if (-not $k) { $k = Join-Path $env:USERPROFILE '.ssh\netscaler_archive' }
    $k
}

function Find-WinScp($Settings) {
    $given = "$($Settings.winscp_path)".Trim()
    $candidates = @()
    if ($given) { $candidates += $given; if ($given -notmatch '\.com$') { $candidates += (Join-Path $given 'WinSCP.com') } }
    foreach ($drive in 'C:', 'D:', 'E:') {
        foreach ($pf in 'Program Files (x86)', 'Program Files') { $candidates += "$drive\$pf\WinSCP\WinSCP.com" }
    }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\WinSCP\WinSCP.com') }
    foreach ($c in $candidates) { if ($c -and (Test-Path -LiteralPath $c)) { return $c } }
    $cmd = Get-Command WinSCP.com -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $null
}

function Invoke-WinScpGet($S, [string]$Remote, [string]$Local) {
    # one WinSCP download. The password goes in through standard input, so it is never on a
    # command line or on disk, and it is blanked out of anything WinSCP prints.
    $q = { param($t) '"' + ("$t" -replace '"', '""') + '"' }
    $hk = if ($S.HostKey) { ' -hostkey=' + (& $q $S.HostKey) } else { '' }
    $cmds = @(
        'option batch abort'
        'option confirm off'
        ('open sftp://' + [Uri]::EscapeDataString($S.User) + '@' + $S.Host + '/ -password=' + (& $q $S.Pass) + ' -timeout=30' + $hk)
        ('get -transfer=binary ' + (& $q $Remote) + ' ' + (& $q $Local))
        'exit'
    )
    $out = $cmds | & $S.WinScp /nointeractiveinput 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0) { return '' }
    $text = (($out | ForEach-Object { "$_" }) | Where-Object { $_ -and $_ -notmatch '^\s*winscp>' }) -join ' '
    if ($S.Pass) { $text = $text.Replace($S.Pass, '****') }
    if ($text -match 'host key|Host key') {
        $text = "the SSH host key of $($S.Host) is not known to WinSCP for $([Environment]::UserName): connect once with the WinSCP window to $($S.Host) and accept the key, or use -SshHostKey. ($text)"
    }
    "WinSCP exit $code`: $($text.Trim())"
}

function Invoke-ScpGet($S, [string]$Remote, [string]$Local) {
    # one scp.exe download with the SSH key; never asks for a password (BatchMode)
    $scp = (Get-Command scp.exe -ErrorAction SilentlyContinue).Source
    if (-not $scp) { return 'scp.exe (Windows OpenSSH client) is not installed on this machine' }
    $scpArgs = @('-q', '-i', $S.SshKey, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=accept-new',
              '-o', 'ConnectTimeout=20', "$($S.User)@$($S.Host):$Remote", $Local)
    $out = & $scp @scpArgs 2>&1
    if ($LASTEXITCODE -ne 0) { return ("scp exit $LASTEXITCODE`: " + (($out | ForEach-Object { "$_" }) -join ' ').Trim()) }
    ''
}

function Invoke-LargeGet($S, [string]$Remote, [string]$Local) {
    if ($S.LargeMethod -eq 'WinSCP') { return Invoke-WinScpGet $S $Remote $Local }
    Invoke-ScpGet $S $Remote $Local
}

function Test-NsScp($S) {
    # picks and checks, once per appliance, how files over 32 MB are copied (in test runs too),
    # by copying the tiny /var/nslog/nslog.nextfile
    if ($S.ScpOk) { return $true }
    if ($S.ScpError) { return $false }
    $problems = @()
    $probe = Join-Path $env:TEMP ('ns-scp-test-' + [guid]::NewGuid().ToString('N'))
    if ($S.WinScp) {
        $S.LargeMethod = 'WinSCP'
        $err = Invoke-LargeGet $S '/var/nslog/nslog.nextfile' $probe
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        if (-not $err) { $S.ScpOk = $true; return $true }
        $problems += $err
    }
    else { $problems += 'WinSCP not found (-WinScpPath)' }
    if ((Get-Command scp.exe -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $S.SshKey)) {
        $S.LargeMethod = 'SCP'
        $err = Invoke-LargeGet $S '/var/nslog/nslog.nextfile' $probe
        Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
        if (-not $err) { $S.ScpOk = $true; return $true }
        $problems += $err
    }
    else { $problems += "no SSH key at $($S.SshKey) for scp.exe" }
    $S.LargeMethod = $null
    $S.ScpError = $problems -join '; '
    $false
}

function Save-NsFileToArchive($S, $Location, $Entry, $DayFolder) {
    # Copies one file from the appliance to the archive share and checks it.
    # Throws when anything is off, so the caller keeps the file on the appliance.
    $sub = 'var_' + ($Location.Trim('/') -replace '^var/', '' -replace '[/\\]', '_')
    $destDir = Join-Path $DayFolder $sub
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    $source = Join-NsPath $Location $Entry.Name
    $method = 'NITRO'

    # 1) get the file into a temporary name on the share; a half-written file never looks complete
    $partial = Join-Path $destDir ("{0}.partial" -f $Entry.Name)
    $useScp = $Entry.Size -gt $script:NitroDownloadLimit
    if (-not $useScp) {
        $loc = [Uri]::EscapeDataString($Location)
        $n = [Uri]::EscapeDataString($Entry.Name)
        try {
            $r = Invoke-Nitro $S GET "/config/systemfile/$($n)?args=filelocation:$loc" $null 600000
            $f = @($r.systemfile)[0]
            if (-not $f -or -not "$($f.filecontent)") { throw 'the appliance returned no file content' }
            [IO.File]::WriteAllBytes($partial, [Convert]::FromBase64String("$($f.filecontent)"))
        }
        catch {
            if ("$_" -match '\b283\b|too large') { $useScp = $true } else { throw }
        }
    }
    if ($useScp) {
        if (-not (Test-NsScp $S)) { throw "file is over the 32 MB NITRO limit and cannot be copied over SSH: $($S.ScpError)" }
        $method = $S.LargeMethod
        # download to local temp first (scp works best with a local path), then move to the share
        $local = Join-Path $env:TEMP ('ns-scp-' + [guid]::NewGuid().ToString('N') + '.tmp')
        $err = Invoke-LargeGet $S $source $local
        if ($err -or -not (Test-Path -LiteralPath $local)) {
            Remove-Item -LiteralPath $local -Force -ErrorAction SilentlyContinue
            throw "$($S.LargeMethod) download failed: $err"
        }
        try { Move-Item -LiteralPath $local -Destination $partial -Force -ErrorAction Stop }
        catch { Remove-Item -LiteralPath $local -Force -ErrorAction SilentlyContinue; throw "could not move the $($S.LargeMethod) copy to the share: $($_.Exception.Message)" }
    }

    # 2) check it
    $len = (Get-Item -LiteralPath $partial).Length
    if ($Entry.Size -gt 0 -and $len -ne [long]$Entry.Size) {
        Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
        throw "size check failed: appliance lists $([long]$Entry.Size) bytes, received $len"
    }
    $hash = (Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash

    # 3) same name already archived today (a second run): keep both unless identical
    $dest = Join-Path $destDir $Entry.Name
    if (Test-Path -LiteralPath $dest) {
        if ((Get-Item -LiteralPath $dest).Length -eq $len -and (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -eq $hash) {
            Remove-Item -LiteralPath $partial -Force
            return [pscustomobject]@{ Path = $dest; Sha256 = $hash; Bytes = $len; AlreadyThere = $true; Method = $method }
        }
        $dest = Join-Path $destDir ("{0}.{1}" -f $Entry.Name, (Get-Date -Format 'HHmmss'))
    }
    Move-Item -LiteralPath $partial -Destination $dest -Force
    if ($Entry.Time) { try { (Get-Item -LiteralPath $dest).LastWriteTime = $Entry.Time } catch { } }

    # 4) record it
    $manifest = Join-Path $DayFolder 'manifest.csv'
    $line = [pscustomobject][ordered]@{
        ArchivedAt     = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
        Appliance      = $S.Host
        SourcePath     = $source
        ArchivedFile   = $dest.Substring($DayFolder.Length).TrimStart('\', '/')
        Bytes          = $len
        SHA256         = $hash
        SourceModified = if ($Entry.Time) { $Entry.Time.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
        ArchivedBy     = "$([Environment]::UserDomainName)\$([Environment]::UserName) on $([Environment]::MachineName) via $method"
    }
    $csv = @($line | ConvertTo-Csv -NoTypeInformation)
    if (-not (Test-Path -LiteralPath $manifest)) { Add-Content -LiteralPath $manifest -Value $csv[0] -Encoding UTF8 }
    Add-Content -LiteralPath $manifest -Value $csv[1] -Encoding UTF8

    [pscustomobject]@{ Path = $dest; Sha256 = $hash; Bytes = $len; AlreadyThere = $false; Method = $method }
}

function Invoke-ArchivePurge($Root, [int]$Days, [bool]$IsReal, $Log) {
    # Removes <IP>\<yyyy>\<yyyy-MM-dd> day folders older than the retention period.
    # Only folders with exactly that shape are looked at; ReadMe and anything else stay.
    if ($Days -lt $script:MinRetentionDays) { & $Log "  retention below $($script:MinRetentionDays) days, nothing purged"; return }
    $cutoff = (Get-Date).Date.AddDays(-$Days)
    & $Log ''
    & $Log "Log archive retention: $Root"
    & $Log "  keep $Days days: day folders dated before $($cutoff.ToString('yyyy-MM-dd')) are removed"
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { & $Log '  ! share not reachable, retention check skipped'; return }
    $purgeLog = Join-Path $Root 'retention-purge.log'
    $who = "$([Environment]::UserDomainName)\$([Environment]::UserName) on $([Environment]::MachineName)"
    $old = @()
    foreach ($ipDir in @(Get-ChildItem -LiteralPath $Root -Directory | Where-Object { $_.Name -match '^\d{1,3}(\.\d{1,3}){3}$' })) {
        foreach ($yearDir in @(Get-ChildItem -LiteralPath $ipDir.FullName -Directory | Where-Object { $_.Name -match '^\d{4}$' })) {
            foreach ($dayDir in @(Get-ChildItem -LiteralPath $yearDir.FullName -Directory | Where-Object { $_.Name -match '^\d{4}-\d{2}-\d{2}$' })) {
                $day = [datetime]::MinValue
                if (-not [datetime]::TryParseExact($dayDir.Name, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$day)) { continue }
                if ($day -lt $cutoff) { $old += $dayDir }
            }
        }
    }
    if (-not $old.Count) { & $Log '  nothing older than the retention period'; return }
    foreach ($d in $old) {
        $files = @(Get-ChildItem -LiteralPath $d.FullName -Recurse -File)
        $mb = ($files | Measure-Object Length -Sum).Sum / 1MB
        $what = "$($d.FullName)  ($($files.Count) files, $(Format-MB $mb))"
        if (-not $IsReal) { & $Log "  would remove $what"; continue }
        try {
            Remove-Item -LiteralPath $d.FullName -Recurse -Force -ErrorAction Stop
            & $Log "  removed $what"
            Add-Content -LiteralPath $purgeLog -Encoding UTF8 -Value ("{0}  removed  {1}  retention {2} days  by {3}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'), $what, $Days, $who)
            $year = Split-Path $d.FullName -Parent
            if (-not @(Get-ChildItem -LiteralPath $year -Force).Count) { Remove-Item -LiteralPath $year -Force -ErrorAction SilentlyContinue }
        }
        catch { & $Log "  ! could NOT remove $($d.FullName): $($_.Exception.Message)" }
    }
}

# ---------------------------------------------------------------- rules

function Get-BuildOf($Name) {
    if ($Name -match '(\d{2}\.\d)-(\d{1,3}\.\d{1,3})') { return "$($Matches[1])-$($Matches[2])" }
    $null
}

function ConvertTo-BuildVersion($Build) { [version]($Build -replace '-', '.') }

function Get-CleanupPlan($Entries, $Running, $Settings) {
    $keepRollback = [bool]$Settings.keep_running_build
    $keepBuilds = @($Settings.keep_builds)
    if ($keepRollback -and $Running) { $keepBuilds += $Running }
    $delete = @(); $keep = @()
    foreach ($e in $Entries) {
        $name = $e.Name
        $build = Get-BuildOf $name
        $isInstall = $e.IsDir -and $name.ToLower().StartsWith('build')
        $isArchive = (-not $e.IsDir) -and ($name -match '\.(tgz|tar|tar\.gz|gz)$')
        $protected = $false
        foreach ($p in $Settings.always_keep) { if ($name -like $p) { $protected = $true } }

        if ($protected) { $keep += , @($e, 'protected file') }
        elseif ($build -and $keepBuilds -contains $build) {
            $why = if ($build -eq $Running) { 'running build (rollback)' } else { 'listed in keep builds' }
            $keep += , @($e, $why)
        }
        elseif (-not $keepRollback) {
            # default, as the client's team asked: every installer file and build folder goes
            if ($isArchive) {
                $why = if ($build) { "installer file, build $build" } else { 'installer file' }
                $delete += , @($e, $why)
            }
            elseif ($isInstall) { $delete += , @($e, "install folder, build $build") }
            else { $keep += , @($e, 'not a build file, left alone') }
        }
        elseif (-not $build) { $keep += , @($e, 'not a recognised build file, left alone') }
        elseif (-not $Running -or (ConvertTo-BuildVersion $build) -gt (ConvertTo-BuildVersion $Running)) {
            # a newer image is most likely the upgrade target
            $keep += , @($e, 'newer than the running build (upgrade image)')
        }
        elseif ($isInstall -or $isArchive) { $delete += , @($e, "old build $build") }
        else { $keep += , @($e, 'not an install folder or archive') }
    }
    @{ Delete = $delete; Keep = $keep }
}

function Get-LogPlan($Entries) {
    # rotated copies end in a number and/or .gz (ns.log.0.gz, messages.3, ns.log.12);
    # the files being written right now never do, so they are always kept
    $delete = @(); $keep = @()
    foreach ($e in $Entries) {
        if ($e.IsDir) { $keep += , @($e, 'folder, left alone'); continue }
        if ($e.Name -match '\.\d+(\.(gz|bz2))?$' -or $e.Name -match '\.(gz|bz2)$') { $delete += , @($e, 'old rotated log') }
        else { $keep += , @($e, 'current log') }
    }
    @{ Delete = $delete; Keep = $keep }
}

function Get-NslogPlan($Entries, [int]$KeepNewest) {
    # newnslog.<n>.tar.gz archives are numbered in a ring (..., 19, 0, 1, ...), so the
    # number says nothing about age: they are ordered by file time instead. The current
    # log (the newnslog folder), nslog.nextfile and every other file are always kept.
    # When any archive has no readable time, nothing is deleted (fail safe).
    $delete = @(); $keep = @()
    $archives = @($Entries | Where-Object { -not $_.IsDir -and $_.Name -match '^newnslog\.\d+\.(tar\.gz|tgz|gz)$' })
    foreach ($e in $Entries) {
        if ($archives -notcontains $e) { $keep += , @($e, 'not an old nslog archive, left alone') }
    }
    if (@($archives | Where-Object { $null -eq $_.Time }).Count) {
        foreach ($e in $archives) { $keep += , @($e, 'archive time could not be read, nothing in /var/nslog is deleted') }
        return @{ Delete = $delete; Keep = $keep }
    }
    $newestFirst = @($archives | Sort-Object Time -Descending)
    for ($i = 0; $i -lt $newestFirst.Count; $i++) {
        $e = $newestFirst[$i]
        $when = $e.Time.ToString('yyyy-MM-dd HH:mm')
        if ($i -lt $KeepNewest) { $keep += , @($e, "one of the newest $KeepNewest archives ($when)") }
        else { $delete += , @($e, "old nslog archive ($when)") }
    }
    @{ Delete = $delete; Keep = $keep }
}

function New-NsBackup($S, $Level) {
    $name = 'preupgrade_' + (Get-Date -Format 'yyyyMMdd_HHmmss')
    $body = @{ systembackup = @{ filename = $name; level = $Level; comment = 'Created by the pre-upgrade cleanup' } }
    # a full backup can take a few minutes
    Invoke-Nitro $S POST '/config/systembackup?action=create' $body 900000 | Out-Null
    "$name.tgz"
}

function Remove-NsBackup($S, $Name) {
    try { Invoke-Nitro $S DELETE "/config/systembackup/$([Uri]::EscapeDataString($Name))" | Out-Null }
    catch {
        $first = "$_"
        try { Remove-NsFile $S $script:BackupFolder $Name } catch { throw $first }
    }
}

# ---------------------------------------------------------------- run

$script:LogFolder = '/var/log'
$script:NslogFolder = '/var/nslog'
$script:BackupFolder = '/var/ns_sys_backup'
$script:TmpFolder = '/var/tmp'
$script:TmpBuildMinAgeDays = 2

function Format-MB($v) { if ($null -eq $v -or "$v" -eq '') { '?' } else { '{0:N0} MB' -f [double]$v } }

function Wait-NewSpace($S, $Before, [double]$ExpectedMB = 0) {
    # The appliance refreshes its disk statistics with a delay (seen up to several minutes).
    # Poll for up to 10 minutes, until at least 80% of the space the deleted files took shows up as free.
    $want = $Before.VarFree + [math]::Max(0, $ExpectedMB) * 0.8
    $space = Get-DiskSpace $S
    $best = $space
    for ($i = 0; $i -lt 120 -and $space.VarFree -lt $want; $i++) {
        for ($t = 0; $t -lt 50; $t++) { Start-Sleep -Milliseconds 100; & $script:Pump }
        $space = Get-DiskSpace $S
        if ($space.VarFree -gt $best.VarFree) { $best = $space }
    }
    $best
}

function Invoke-Appliance($NsHost, $Settings, $User, $Pass, [bool]$IsReal, $Log) {
    $row = [ordered]@{
        Appliance = $NsHost; Node = ''; RunningBuild = ''; VarFreeBeforeMB = ''; FlashFreeMB = ''
        Items = 0; FreedMB = 0; VarFreeAfterMB = ''; MinVarMB = $Settings.minimum_var_mb; Result = ''
        LogsArchived = 0; LogArchive = ''; Notes = ''
    }
    & $Log ''
    & $Log "=== $NsHost ==="

    $protocols = if ($Settings.protocol -eq 'auto') { @('https', 'http') } else { @($Settings.protocol) }
    $S = $null; $lastErr = $null
    foreach ($p in $protocols) {
        try { $S = Connect-NetScaler $NsHost $p $User $Pass; break }
        catch {
            $lastErr = "$_"
            if ($lastErr -notmatch '^cannot reach') { break }
        }
    }
    if (-not $S) {
        & $Log "  login failed: $lastErr"
        $row.Result = 'ERROR'; $row.Notes = "login failed: $lastErr"
        return [pscustomobject]$row
    }
    & $Log "  connected over $($S.Protocol)"
    # for copying files over 32 MB over SSH (WinSCP with the password, or scp.exe with a key);
    # the password stays in memory only
    $S.User = $User; $S.Pass = $Pass; $S.SshKey = Get-SshKeyPath $Settings; $S.WinScp = Find-WinScp $Settings
    $S.HostKey = "$($Settings.ssh_hostkey)".Trim(); $S.LargeMethod = $null; $S.ScpOk = $false; $S.ScpError = $null

    try {
        $running, $versionText = Get-RunningBuild $S
        $node = Get-HaState $S
        $before = Get-DiskSpace $S
        $row.Node = $node
        $row.RunningBuild = if ($running) { $running } else { $versionText }
        $row.VarFreeBeforeMB = [math]::Round($before.VarFree)
        $row.FlashFreeMB = [math]::Round($before.FlashFree)
        & $Log "  node: $node   running build: $($row.RunningBuild)"
        & $Log "  /var free: $(Format-MB $before.VarFree)   /flash free: $(Format-MB $before.FlashFree)"
        & $Log "  required: /var $(Format-MB $Settings.minimum_var_mb), /flash $(Format-MB $Settings.minimum_flash_mb)"
        if ($Settings.target_build) {
            if (-not $running) {
                # cannot compare, so do nothing rather than guess
                $row.Result = 'ERROR'; $row.Notes = "running build could not be read ($versionText)"
                & $Log "  ! running build could not be read, nothing done on this appliance"
                return [pscustomobject]$row
            }
            if ((ConvertTo-BuildVersion $running) -ge (ConvertTo-BuildVersion $Settings.target_build)) {
                $row.Result = 'ALREADY UPGRADED'; $row.Notes = "already on $running (target $($Settings.target_build))"
                & $Log "  already on $running, target is $($Settings.target_build): nothing to clean, skipped"
                return [pscustomobject]$row
            }
        }

        # audit: old logs may only be deleted once they are safely on the archive share
        $archiveDay = $null
        $archiveProblem = $null
        $logsWanted = $Settings.clean_logs -or $Settings.clean_nslog
        if ($Settings.archive_logs -and $logsWanted) {
            $root = Resolve-ArchiveRoot $Settings $NsHost
            if (-not $root) { $archiveProblem = "no log archive share is set for $NsHost (use -ArchiveRoot)" }
            else {
                $archiveProblem = Test-ArchiveWritable $root
                $archiveDay = Get-ArchiveDayFolder $root $NsHost (Get-Date)
                $row.LogArchive = $archiveDay
            }
            & $Log ''
            if ($archiveProblem) {
                & $Log "  log archive: ! $archiveProblem"
                & $Log '    old logs in /var/log and /var/nslog are NOT cleaned on this appliance'
            }
            else { & $Log "  log archive: $archiveDay  (logs are copied here before they are deleted)" }
        }
        elseif ($logsWanted) {
            & $Log ''
            & $Log '  log archive: OFF (-NoArchive), old logs are deleted without a copy'
        }
        $logsAllowed = -not $archiveProblem
        $archiveNote = if ($archiveDay -and -not $archiveProblem) { ', archived to the share first' } else { '' }

        $toDelete = @()
        # files that are kept, for the review report
        $keepRows = New-Object System.Collections.ArrayList
        $addKeep = { param($folder, $e, $why)
            [void]$keepRows.Add(@($folder, $e, $why)) }
        $buildFolders =@($Settings.cleanup_folders | Where-Object { $_.TrimEnd('/') -notin @($script:LogFolder, $script:BackupFolder, $script:NslogFolder) })
        foreach ($folder in $buildFolders) {
            $entries = @(Get-NsFiles $S $folder)
            $plan = Get-CleanupPlan $entries $running $Settings
            & $Log ''
            & $Log "  $folder"
            foreach ($item in $plan.Delete) {
                $e = $item[0]
                $size = if ($e.IsDir) { Get-NsDirSize $S (Join-NsPath $folder $e.Name) } else { $e.Size }
                $toDelete += , @($folder, $e, $size, $false)
                $slash = if ($e.IsDir) { '/' } else { '' }
                & $Log "    DELETE  $($e.Name)$slash  ($(Format-MB ($size / 1MB)))  $($item[1])"
            }
            foreach ($item in $plan.Keep) {
                $slash = if ($item[0].IsDir) { '/' } else { '' }
                & $Log "    keep    $($item[0].Name)$slash  $($item[1])"
                & $addKeep $folder $item[0] $item[1]
            }
            if ($entries.Count -eq 0) { & $Log '    (empty)' }
        }

        if (-not $Settings.clean_logs) {
            # /var/log is out of scope; list it in the report as kept, so the review shows it is untouched
            try {
                $lp = Get-LogPlan @(Get-NsFiles $S $script:LogFolder)
                foreach ($item in $lp.Delete) { & $addKeep $script:LogFolder $item[0] 'rotated log, left on the appliance (CLEAN_VAR_LOG = no)' }
                foreach ($item in $lp.Keep) { & $addKeep $script:LogFolder $item[0] $item[1] }
                & $Log ''
                & $Log "  $($script:LogFolder): left alone ($(@($lp.Delete).Count) rotated logs and $(@($lp.Keep).Count) current files are kept)"
            } catch { }
        }

        $logsReadable = $true
        if ($Settings.clean_logs -and -not $logsAllowed) {
            & $Log ''
            & $Log "  $($script:LogFolder): skipped, the log archive share is not available"
        }
        if ($Settings.clean_logs -and $logsAllowed) {
            try { $entries = @(Get-NsFiles $S $script:LogFolder) }
            catch {
                & $Log ''
                & $Log "  $($script:LogFolder): could not read it ($_), skipped"
                $logsReadable = $false; $entries = @()
            }
        }
        if ($Settings.clean_logs -and $logsAllowed -and $logsReadable) {
            $plan = Get-LogPlan $entries
            & $Log ''
            & $Log "  $($script:LogFolder)"
            foreach ($item in $plan.Delete) {
                $e = $item[0]
                $toDelete += , @($script:LogFolder, $e, $e.Size, [bool]$archiveNote)
                $big = if ($archiveNote -and $e.Size -gt $script:NitroDownloadLimit) { '  (over 32 MB: copied over SSH)' } else { '' }
                & $Log "    DELETE  $($e.Name)  ($(Format-MB ($e.Size / 1MB)))  $($item[1])$archiveNote$big"
            }
            $current = @($plan.Keep | Where-Object { -not $_[0].IsDir }).Count
            & $Log "    keep    $current current log files (never deleted)"
            foreach ($item in $plan.Keep) { & $addKeep $script:LogFolder $item[0] $item[1] }
            if ($plan.Delete.Count -eq 0) { & $Log '    (no old logs)' }
        }

        if ($Settings.clean_nslog -and -not $logsAllowed) {
            & $Log ''
            & $Log "  $($script:NslogFolder): skipped, the log archive share is not available"
        }
        if ($Settings.clean_nslog -and $logsAllowed) {
            & $Log ''
            & $Log "  $($script:NslogFolder)  (keep the newest $($Settings.nslog_keep) archives)"
            $nsEntries = $null
            try { $nsEntries = @(Get-NsFiles $S $script:NslogFolder) }
            catch { & $Log "    could not read it ($_), skipped" }
            if ($null -ne $nsEntries) {
                $plan = Get-NslogPlan $nsEntries $Settings.nslog_keep
                foreach ($item in $plan.Delete) {
                    $e = $item[0]
                    $toDelete += , @($script:NslogFolder, $e, $e.Size, [bool]$archiveNote)
                    $big = if ($archiveNote -and $e.Size -gt $script:NitroDownloadLimit) { '  (over 32 MB: copied over SSH)' } else { '' }
                    & $Log "    DELETE  $($e.Name)  ($(Format-MB ($e.Size / 1MB)))  $($item[1])$archiveNote$big"
                }
                foreach ($item in $plan.Keep) {
                    $slash = if ($item[0].IsDir) { '/' } else { '' }
                    & $Log "    keep    $($item[0].Name)$slash  $($item[1])"
                    & $addKeep $script:NslogFolder $item[0] $item[1]
                }
                if ($plan.Delete.Count -eq 0) { & $Log '    (no old archives to remove)' }
            }
        }

        # files over 32 MB are copied with scp: check it works now, in test runs too
        $bigLogs = @($toDelete | Where-Object { $_[3] -and $_[2] -gt $script:NitroDownloadLimit })
        if ($bigLogs.Count) {
            & $Log ''
            if (Test-NsScp $S) {
                $how = if ($S.LargeMethod -eq 'WinSCP') { "WinSCP ($($S.WinScp))" } else { "scp.exe with key $($S.SshKey)" }
                & $Log "  large files: $($bigLogs.Count) over 32 MB, SSH copy OK with $how, they will be archived"
            }
            else {
                & $Log "  large files: ! $($bigLogs.Count) over 32 MB cannot be archived: $($S.ScpError)"
                & $Log '    they are kept on the appliance'
            }
        }

        if ($Settings.clean_tmp_builds) {
            # unpacked installers that an earlier upgrade left in /var/tmp/nsbuild<number>
            & $Log ''
            & $Log "  $($script:TmpFolder)  (leftover upgrade folders nsbuild*)"
            $tmpEntries = $null
            try { $tmpEntries = @(Get-NsFiles $S $script:TmpFolder) }
            catch { & $Log "    could not read it ($_), skipped" }
            if ($null -ne $tmpEntries) {
                $found = 0
                foreach ($e in @($tmpEntries | Where-Object { $_.IsDir -and $_.Name -match '^nsbuild\d+$' })) {
                    $found++
                    $path = Join-NsPath $script:TmpFolder $e.Name
                    $inner = @()
                    try { $inner = @(Get-NsFiles $S $path) } catch { }
                    $builds = @($inner | ForEach-Object { Get-BuildOf $_.Name } | Where-Object { $_ } | Sort-Object -Unique)
                    $age = if ($e.Time) { ((Get-Date) - $e.Time).TotalDays } else { $null }
                    $why = $null
                    if ($builds.Count -ne 1) { $why = 'the build inside could not be identified' }
                    elseif (-not $running) { $why = 'the running build is unknown' }
                    elseif ((ConvertTo-BuildVersion $builds[0]) -gt (ConvertTo-BuildVersion $running)) {
                        $why = "holds $($builds[0]), newer than the running $running (may be a staged upgrade)"
                    }
                    elseif ($null -eq $age -or $age -lt $script:TmpBuildMinAgeDays) {
                        $why = "changed in the last $($script:TmpBuildMinAgeDays) days (an upgrade may be in progress)"
                    }
                    if ($why) { & $Log "    keep    $($e.Name)/  $why"; & $addKeep $script:TmpFolder $e $why; continue }
                    $size = Get-NsDirSize $S $path
                    $toDelete += , @($script:TmpFolder, $e, $size, $false)
                    & $Log "    DELETE  $($e.Name)/  ($(Format-MB ($size / 1MB)))  leftover from the $($builds[0]) upgrade, appliance runs $running"
                }
                if (-not $found) { & $Log '    (no leftover upgrade folders)' }
            }
        }

        if (-not $Settings.replace_backup) {
            try {
                foreach ($b in @(Get-NsFiles $S $script:BackupFolder | Where-Object { -not $_.IsDir })) { & $addKeep $script:BackupFolder $b 'backup, left alone (REPLACE_BACKUP = no)' }
            } catch { }
        }

        $oldBackups = @()
        $backupReadable = $true
        if ($Settings.replace_backup) {
            try { $oldBackups = @(Get-NsFiles $S $script:BackupFolder | Where-Object { -not $_.IsDir -and $_.Name -match '\.tgz$' }) }
            catch {
                & $Log ''
                & $Log "  $($script:BackupFolder): could not read it ($_), backup step skipped"
                $backupReadable = $false; $oldBackups = @()
            }
        }
        if ($Settings.replace_backup -and $backupReadable) {
            & $Log ''
            & $Log "  $($script:BackupFolder)"
            & $Log "    NEW     a fresh $($Settings.backup_level) backup is created first"
            foreach ($b in $oldBackups) {
                & $Log "    DELETE  $($b.Name)  ($(Format-MB ($b.Size / 1MB)))  old backup, removed once the new one exists"
            }
            if ($oldBackups.Count -eq 0) { & $Log '    (no old backups)' }
        }

        # one row per file for the review report (reports\cleanup-<kind>-<stamp>-files.csv)
        $what = @{ '/var/log' = 'rotated log'; '/var/nslog' = 'old nslog archive (newnslog.*.tar.gz)'; '/var/tmp' = 'leftover upgrade folder'; '/var/nsinstall' = 'installer (old build / rollback image)' }
        foreach ($d in $toDelete) {
            $folder, $e, $size, $mustArchive = $d
            $action = 'DELETE'; $to = ''
            if ($mustArchive) {
                if ($size -gt $script:NitroDownloadLimit -and -not $S.ScpOk) { $action = 'KEEP (cannot be archived)' }
                else { $action = 'ARCHIVE then DELETE'; $to = Join-Path (Join-Path $archiveDay ('var_' + ($folder.Trim('/') -replace '^var/', '' -replace '[/\\]', '_'))) $e.Name }
            }
            [void]$script:PlanRows.Add([pscustomobject][ordered]@{
                Appliance = $NsHost; Node = $node; Folder = $folder; File = $e.Name + $(if ($e.IsDir) { '/' } else { '' })
                SizeMB = [math]::Round($size / 1MB, 1); Action = $action; ArchiveTo = $to
                Modified = if ($e.Time) { $e.Time.ToString('yyyy-MM-dd HH:mm') } else { '' }; What = "$($what[$folder])"
            })
        }
        foreach ($k in $keepRows) {
            $folder, $e, $why = $k
            [void]$script:PlanRows.Add([pscustomobject][ordered]@{
                Appliance = $NsHost; Node = $node; Folder = $folder; File = $e.Name + $(if ($e.IsDir) { '/' } else { '' })
                SizeMB = [math]::Round([double]$e.Size / 1MB, 1); Action = 'KEEP'; ArchiveTo = ''
                Modified = if ($e.Time) { $e.Time.ToString('yyyy-MM-dd HH:mm') } else { '' }; What = "$why"
            })
        }
        foreach ($b in $oldBackups) {
            [void]$script:PlanRows.Add([pscustomobject][ordered]@{
                Appliance = $NsHost; Node = $node; Folder = $script:BackupFolder; File = $b.Name
                SizeMB = [math]::Round($b.Size / 1MB, 1); Action = 'DELETE after a new backup is made'; ArchiveTo = ''
                Modified = if ($b.Time) { $b.Time.ToString('yyyy-MM-dd HH:mm') } else { '' }; What = 'old system backup'
            })
        }

        $freed = 0
        foreach ($d in $toDelete) { $freed += $d[2] / 1MB }
        foreach ($b in $oldBackups) { $freed += $b.Size / 1MB }
        $failures = @()
        $notArchived = @()
        $archived = 0
        $backupNote = ''
        $done = 0
        if ($IsReal) {
            & $Log ''
            foreach ($d in $toDelete) {
                $folder, $e, $size, $mustArchive = $d
                $path = Join-NsPath $folder $e.Name
                if ($mustArchive) {
                    try {
                        $copy = Save-NsFileToArchive $S $folder $e $archiveDay
                        $archived++
                        $how = if ($copy.AlreadyThere) { 'already archived' } else { "archived ($($copy.Method))" }
                        & $Log "  $how $path  ->  $($copy.Path)  sha256 $($copy.Sha256.Substring(0, 16))..."
                    }
                    catch {
                        $notArchived += $e.Name
                        $freed -= $size / 1MB
                        & $Log "  could NOT archive $($path): $_"
                        & $Log '    kept on the appliance (a log is never deleted without its archive copy)'
                        & $script:Pump
                        continue
                    }
                }
                try {
                    if ($e.IsDir) { Remove-NsDir $S $folder $e.Name } else { Remove-NsFile $S $folder $e.Name }
                    & $Log "  deleted $path"
                    $done++
                }
                catch {
                    $failures += $e.Name
                    $freed -= $size / 1MB
                    & $Log "  could NOT delete $($path): $_"
                    & $Log '    remove it on the NetScaler Disk Cleanup page instead'
                }
                & $script:Pump
            }

            if ($Settings.replace_backup -and $backupReadable) {
                $newBackup = $null
                try {
                    & $Log "  creating a new $($Settings.backup_level) backup (this can take a few minutes)..."
                    $newBackup = New-NsBackup $S $Settings.backup_level
                    & $Log "  created backup $($script:BackupFolder)/$newBackup"
                }
                catch {
                    & $Log "  could NOT create a new backup: $_"
                    & $Log '    the old backups are kept, so the appliance is never left without one'
                    $backupNote = 'new backup failed, old backups kept'
                    foreach ($b in $oldBackups) { $freed -= $b.Size / 1MB }
                }
                if ($newBackup) {
                    foreach ($b in $oldBackups) {
                        if ($b.Name -eq $newBackup) { continue }
                        try {
                            Remove-NsBackup $S $b.Name
                            & $Log "  deleted old backup $($b.Name)"
                            $done++
                        }
                        catch {
                            $failures += $b.Name
                            $freed -= $b.Size / 1MB
                            & $Log "  could NOT delete old backup $($b.Name): $_"
                        }
                    }
                }
            }
            # space the deleted files took, less what the new backup takes back (assume the largest old one)
            $expect = $freed
            if ($Settings.replace_backup -and $backupReadable -and $oldBackups.Count) { $expect -= (@($oldBackups | Sort-Object Size)[-1]).Size / 1MB }
            if ($toDelete.Count -or $oldBackups.Count) { & $Log ''; & $Log '  waiting for the appliance to update its disk statistics...' }
            $after = if ($toDelete.Count) { Wait-NewSpace $S $before $expect } else { Get-DiskSpace $S }
            if ($toDelete.Count -and $expect -gt 100 -and ($after.VarFree - $before.VarFree) -lt $expect * 0.5) {
                & $Log "  note: the appliance still reports less free space than was deleted ($(Format-MB $expect)); it can take longer to update."
                & $Log '        Check later with System > System Upgrade > Check Disk Space, or shell: df -h /var'
            }
            $varAfter = $after.VarFree; $flashAfter = $after.FlashFree
            # measured, so it already includes the space the new backup took
            $freed = $after.VarFree - $before.VarFree
        }
        else {
            $done = $toDelete.Count + $oldBackups.Count
            # logs over the NITRO download limit cannot be archived, so they will be kept: do not count them
            $tooBig = if ($S.ScpOk) { @() } else { @($toDelete | Where-Object { $_[3] -and $_[2] -gt $script:NitroDownloadLimit }) }
            if ($tooBig.Count) {
                $mb = ($tooBig | ForEach-Object { $_[2] } | Measure-Object -Sum).Sum / 1MB
                $freed -= $mb
                $done -= $tooBig.Count
                & $Log ''
                & $Log "  (estimate leaves out $($tooBig.Count) file(s) over 32 MB, $(Format-MB $mb), that cannot be archived and will be kept)"
            }
            if ($Settings.replace_backup -and $backupReadable -and $oldBackups.Count) {
                # the fresh backup takes space back; assume it is about as big as the largest old one
                $guess = (@($oldBackups | Sort-Object Size)[-1]).Size / 1MB
                $freed -= $guess
                & $Log ''
                & $Log "  (estimate allows $(Format-MB $guess) for the new backup)"
            }
            $varAfter = $before.VarFree + $freed; $flashAfter = $before.FlashFree
        }

        $ok = ($varAfter -ge $Settings.minimum_var_mb) -and ($flashAfter -ge $Settings.minimum_flash_mb)
        $label = if ($ok) { 'PASS' } else { 'FAIL' }
        if (-not $IsReal) { $label += ' (projected)' }
        $row.Items = $done
        $row.FreedMB = [math]::Round($freed)
        $row.VarFreeAfterMB = [math]::Round($varAfter)
        $row.Result = $label
        $row.LogsArchived = if ($IsReal) { $archived } else { @($toDelete | Where-Object { $_[3] }).Count }
        $notes = @()
        if ($archiveProblem) { $notes += "logs not cleaned, log archive share unavailable: $archiveProblem" }
        if ($notArchived.Count) { $notes += 'could not archive, kept on appliance: ' + ($notArchived -join ', ') }
        if ($failures.Count) { $notes += 'failed to delete: ' + ($failures -join ', ') }
        if ($backupNote) { $notes += $backupNote }
        $row.Notes = $notes -join '; '
        $word = if ($IsReal) { 'after cleanup' } else { 'after cleanup (estimate)' }
        & $Log ''
        & $Log "  /var free $($word): $(Format-MB $varAfter)  ->  $label"
        if (-not $ok) { & $Log '  still below the minimum: needs manual attention before the upgrade job' }
    }
    catch {
        & $Log "  error: $_"
        $row.Result = 'ERROR'; $row.Notes = "$_"
    }
    finally { Disconnect-NetScaler $S }
    [pscustomobject]$row
}

function Invoke-Cleanup($Settings, $User, $Pass, [bool]$IsReal, $Log, $OnRow) {
    New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $kind = if ($IsReal) { 'real' } else { 'test' }
    $logPath = Join-Path $ReportDir "cleanup-$kind-$stamp.log"
    $csvPath = Join-Path $ReportDir "cleanup-$kind-$stamp.csv"
    $filesPath = Join-Path $ReportDir "cleanup-$kind-$stamp-files.csv"
    $script:PlanRows = New-Object System.Collections.ArrayList
    $fileLog = { param($m) & $Log $m; Add-Content -Path $logPath -Value $m -Encoding UTF8 }.GetNewClosure()

    $title = if ($IsReal) { 'REAL RUN: files will be deleted' } else { 'TEST RUN: nothing will be deleted' }
    & $fileLog "$title  ($stamp)"
    $rows = @()
    foreach ($h in $Settings.appliances) {
        $r = Invoke-Appliance $h $Settings $User $Pass $IsReal $fileLog
        $rows += $r
        if ($OnRow) { & $OnRow $r }
    }
    # retention on the log archive share(s) these appliances use; a test run only lists
    if ($Settings.archive_logs -and ($Settings.clean_logs -or $Settings.clean_nslog)) {
        $roots = @($Settings.appliances | ForEach-Object { Resolve-ArchiveRoot $Settings $_ } | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($root in $roots) {
            try { Invoke-ArchivePurge $root ([int]$Settings.retention_days) $IsReal $fileLog }
            catch { & $fileLog "  ! retention check on $root failed: $_" }
        }
    }

    $rows | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

    & $fileLog ''
    & $fileLog 'Summary'
    foreach ($r in $rows) {
        & $fileLog ('  {0,-20} {1,-12} /var {2,10} -> {3,10}  {4}' -f $r.Appliance, $r.Node,
            (Format-MB $r.VarFreeBeforeMB), (Format-MB $r.VarFreeAfterMB), $r.Result)
    }
    $script:PlanRows | Sort-Object Appliance, Folder, @{ Expression = { $_.Action -eq 'KEEP' } }, File |
        Export-Csv -Path $filesPath -NoTypeInformation -Encoding UTF8
    & $fileLog "Report saved: $csvPath"
    & $fileLog "File list saved: $filesPath  ($($script:PlanRows.Count) files)"

    # keep a copy of the reports on the log share, for review: <share>\_cleanup-reports\<yyyy>\
    $shares = @($Settings.appliances | ForEach-Object { Resolve-ArchiveRoot $Settings $_ } | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($root in $shares) {
        try {
            $dest = Join-Path (Join-Path $root '_cleanup-reports') (Get-Date -Format 'yyyy')
            New-Item -ItemType Directory -Force -Path $dest -ErrorAction Stop | Out-Null
            foreach ($f in $logPath, $csvPath, $filesPath) { if (Test-Path -LiteralPath $f) { Copy-Item -LiteralPath $f -Destination $dest -Force -ErrorAction Stop } }
            & $Log "Reports copied to $dest"
        }
        catch { & $Log "  (could not copy the reports to $root\_cleanup-reports: $($_.Exception.Message))" }
    }
    $csvPath
}

# ---------------------------------------------------------------- command line

if ($Cli) {
    try {
        $settings = Read-Settings
        if ($Appliances) { $settings.appliances = @($Appliances -split '[,\s]+' | Where-Object { $_ }) }
        if ($NslogKeep -ge 0) {
            if ($NslogKeep -lt 3) { Write-Host 'ERROR: -NslogKeep must be 3 or more'; exit 2 }
            $settings.nslog_keep = $NslogKeep
        }
        if ($Username) { $settings.username = $Username }
        if ($KeepRunningBuild) { $settings.keep_running_build = $true }
        if ($CleanLogs) { $settings.clean_logs = $true }
        if ($NoLogs) { $settings.clean_logs = $false }
        if ($ReplaceBackup) { $settings.replace_backup = $true }
        if ($NoBackup) { $settings.replace_backup = $false }
        if ($NoNslog) { $settings.clean_nslog = $false }
        if ($NoTmpBuilds) { $settings.clean_tmp_builds = $false }
        if ($SshKey) { $settings.ssh_key = $SshKey }
        if ($WinScpPath) { $settings.winscp_path = $WinScpPath }
        if ($SshHostKey) { $settings.ssh_hostkey = $SshHostKey }
        if ($BackupLevel) { $settings.backup_level = $BackupLevel }
        if ($MinVarMB -ge 0) { $settings.minimum_var_mb = $MinVarMB }
        if ($MinFlashMB -ge 0) { $settings.minimum_flash_mb = $MinFlashMB }
        if ($ArchiveRoot) { $settings.archive_root = $ArchiveRoot.Trim() }
        if ($RetentionDays -ge 0) { $settings.retention_days = $RetentionDays }
        if ($NoArchive) { $settings.archive_logs = $false }
        $settings['target_build'] = ''
        if ($TargetBuild) {
            if ($TargetBuild -notmatch '^\d{2}\.\d-\d{1,3}\.\d{1,3}$') { Write-Host "ERROR: -TargetBuild must look like 14.1-73.58"; exit 2 }
            $settings['target_build'] = $TargetBuild
        }
        Write-Host ("Settings: appliances={0}; keep running build={1}; logs={2}; backup={3} ({4}); nslog={5} (keep {6}); min /var {7} MB; target build={8}" -f
            ($settings.appliances -join ','), [bool]$settings.keep_running_build, [bool]$settings.clean_logs, [bool]$settings.replace_backup,
            $settings.backup_level, [bool]$settings.clean_nslog, $settings.nslog_keep, $settings.minimum_var_mb,
            $(if ($settings.target_build) { $settings.target_build } else { '(none)' }))
        Write-Host ("Log archive: {0}" -f $(if ($settings.archive_logs) { "$($settings.archive_root), keep $($settings.retention_days) days" } else { 'OFF (-NoArchive)' }))
        $problem = Test-Settings $settings
        if ($problem) { Write-Host "ERROR: $problem"; exit 2 }
        if (-not $Username) { $Username = $settings.username }
        $pass = $env:NS_PASSWORD
        if (-not $pass) {
            if (-not [Environment]::UserInteractive) { Write-Host 'ERROR: set the NS_PASSWORD environment variable'; exit 2 }
            $sec = Read-Host "Password for $Username" -AsSecureString
            $pass = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
        }
        $script:CliRows = New-Object System.Collections.ArrayList
        Invoke-Cleanup $settings $Username $pass $Real.IsPresent { param($m) Write-Host $m } { param($r) [void]$script:CliRows.Add($r) } | Out-Null
        $bad = @($script:CliRows | Where-Object { $_.Result -notlike 'PASS*' -and $_.Result -ne 'ALREADY UPGRADED' })
        $done = @($script:CliRows | Where-Object { $_.Result -eq 'ALREADY UPGRADED' })
        foreach ($r in @($script:CliRows | Where-Object { $_.Notes -match 'archive' })) {
            Write-Host ''
            Write-Host "WARNING: $($r.Appliance): $($r.Notes)"
        }
        if ($bad.Count) {
            Write-Host ''
            Write-Host "RESULT: $($bad.Count) of $($script:CliRows.Count) appliance(s) did not pass: $(($bad | ForEach-Object { "$($_.Appliance)=$($_.Result)" }) -join ', ')"
            # only short of space (no errors): exit 4, so a pipeline can still offer the real cleanup
            if (-not @($bad | Where-Object { $_.Result -notlike 'FAIL*' }).Count) { exit 4 }
            exit 1
        }
        if ($done.Count) {
            Write-Host ''
            Write-Host "RESULT: already on the target build: $(($done | ForEach-Object { "$($_.Appliance)=$($_.RunningBuild)" }) -join ', ')"
            exit 3
        }
        Write-Host ''
        Write-Host "RESULT: all $($script:CliRows.Count) appliance(s) PASS"
        exit 0
    }
    catch {
        Write-Host "ERROR: $_"
        exit 1
    }
}

# ---------------------------------------------------------------- window

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()
$script:Pump = { [System.Windows.Forms.Application]::DoEvents() }

$Ink = [Drawing.Color]::FromArgb(27, 36, 48)
$Paper = [Drawing.Color]::FromArgb(244, 241, 234)
$Amber = [Drawing.Color]::FromArgb(222, 150, 48)
$Danger = [Drawing.Color]::FromArgb(178, 58, 58)
$Muted = [Drawing.Color]::FromArgb(105, 112, 122)
$PassBg = [Drawing.Color]::FromArgb(222, 240, 228)
$FailBg = [Drawing.Color]::FromArgb(250, 232, 214)
$ErrBg = [Drawing.Color]::FromArgb(246, 222, 222)
$FontBody = New-Object Drawing.Font('Segoe UI', 9.5)
$Bold = New-Object Drawing.Font('Segoe UI Semibold', 9.5)
$Small = New-Object Drawing.Font('Segoe UI', 8.5)

$form = New-Object Windows.Forms.Form
$form.Text = 'NetScaler Pre-Upgrade Cleanup'
$form.ClientSize = New-Object Drawing.Size(1100, 816)
$form.StartPosition = 'CenterScreen'
$form.BackColor = $Paper
$form.Font = $FontBody
$form.AutoScaleMode = 'None'
$form.AutoScroll = $true

$header = New-Object Windows.Forms.Panel
$header.SetBounds(0, 0, 1100, 78)
$header.BackColor = $Ink
$form.Controls.Add($header)

$accent = New-Object Windows.Forms.Panel
$accent.SetBounds(0, 78, 1100, 4)
$accent.BackColor = $Amber
$form.Controls.Add($accent)

$title = New-Object Windows.Forms.Label
$title.Text = 'NetScaler Pre-Upgrade Cleanup'
$title.Font = New-Object Drawing.Font('Segoe UI Semibold', 16)
$title.ForeColor = [Drawing.Color]::White
$title.SetBounds(22, 12, 700, 34)
$header.Controls.Add($title)

$subtitle = New-Object Windows.Forms.Label
$subtitle.Text = 'Run before creating the upgrade job.  Frees space in /var.  Never starts an upgrade.'
$subtitle.ForeColor = [Drawing.Color]::FromArgb(190, 198, 208)
$subtitle.SetBounds(24, 47, 800, 22)
$header.Controls.Add($subtitle)

function New-Label($text, $x, $y, $w = 330) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $text; $l.Font = $Bold; $l.ForeColor = $Ink
    $l.SetBounds($x, $y, $w, 20)
    $form.Controls.Add($l); $l
}
function New-Hint($text, $x, $y, $w = 330) {
    $l = New-Object Windows.Forms.Label
    $l.Text = $text; $l.Font = $Small; $l.ForeColor = $Muted
    $l.SetBounds($x, $y, $w, 18)
    $form.Controls.Add($l); $l
}
function New-Box($x, $y, $w = 330, $h = 26) {
    $t = New-Object Windows.Forms.TextBox
    $t.SetBounds($x, $y, $w, $h); $t.BorderStyle = 'FixedSingle'
    $form.Controls.Add($t); $t
}
function New-Button($text, $x, $y, $w, $back, $fore) {
    $b = New-Object Windows.Forms.Button
    $b.Text = $text; $b.SetBounds($x, $y, $w, 36)
    $b.FlatStyle = 'Flat'; $b.Font = $Bold
    $b.BackColor = $back; $b.ForeColor = $fore
    $b.FlatAppearance.BorderColor = $fore
    $b.Cursor = [Windows.Forms.Cursors]::Hand
    $form.Controls.Add($b); $b
}

# ---- settings column
$x = 24
$sectionLabel = New-Label 'SETTINGS' $x 98
$sectionLabel.ForeColor = $Amber

New-Label 'NetScaler appliances' $x 126 | Out-Null
New-Hint 'One IP per line. List both nodes of each HA pair.' $x 145 | Out-Null
$tbHosts = New-Box $x 166 330 92
$tbHosts.Multiline = $true; $tbHosts.ScrollBars = 'Vertical'

New-Label 'Username' $x 270 160 | Out-Null
$tbUser = New-Box $x 291 160
New-Label 'Password' ($x + 170) 270 160 | Out-Null
$tbPass = New-Box ($x + 170) 291 160
$tbPass.UseSystemPasswordChar = $true
New-Hint 'Your normal NetScaler login. Never saved.' $x 320 | Out-Null

New-Label 'Connection' $x 346 | Out-Null
$cbProto = New-Object Windows.Forms.ComboBox
$cbProto.DropDownStyle = 'DropDownList'
$cbProto.SetBounds($x, 367, 330, 26)
[void]$cbProto.Items.AddRange(@('auto  (https, then http)', 'https only', 'http only'))
$form.Controls.Add($cbProto)

function New-Check($text, $y) {
    $c = New-Object Windows.Forms.CheckBox
    $c.Text = $text; $c.SetBounds($x, $y, 330, 22)
    $form.Controls.Add($c); $c
}

New-Label 'What to clean' $x 404 | Out-Null
New-Hint '/var/nsinstall: old build folders and .tgz files, always.' $x 423 | Out-Null
$chkLogs = New-Check '/var/log: delete old rotated logs' 444
$chkBackup = New-Check '/var/ns_sys_backup: replace backup' 468
$chkBackup.Width = 262
$cbLevel = New-Object Windows.Forms.ComboBox
$cbLevel.DropDownStyle = 'DropDownList'
$cbLevel.SetBounds(($x + 266), 467, 64, 24)
[void]$cbLevel.Items.AddRange(@('full', 'basic'))
$form.Controls.Add($cbLevel)
$chkRunning = New-Check 'Keep the running build .tgz (rollback)' 492
$chkNslog = New-Check '/var/nslog: old archives, keep newest' 516
$chkNslog.Width = 262
$numNslog = New-Object Windows.Forms.NumericUpDown
$numNslog.SetBounds(($x + 266), 515, 64, 24); $numNslog.Minimum = 3; $numNslog.Maximum = 50
$form.Controls.Add($numNslog)

New-Label 'Also keep these builds' $x 550 | Out-Null
New-Hint 'e.g. 14.1-73.49' $x 569 | Out-Null
$tbKeepBuilds = New-Box $x 590

New-Label 'Never delete' $x 626 | Out-Null
New-Hint 'File names or patterns, comma separated.' $x 645 | Out-Null
$tbAlwaysKeep = New-Box $x 666

New-Label 'Minimum free /var (MB)' $x 702 160 | Out-Null
$numVar = New-Object Windows.Forms.NumericUpDown
$numVar.SetBounds($x, 723, 160, 26); $numVar.Maximum = 1000000; $numVar.ThousandsSeparator = $true
$form.Controls.Add($numVar)
New-Label 'Minimum free /flash (MB)' ($x + 170) 702 160 | Out-Null
$numFlash = New-Object Windows.Forms.NumericUpDown
$numFlash.SetBounds(($x + 170), 723, 160, 26); $numFlash.Maximum = 1000000; $numFlash.ThousandsSeparator = $true
$form.Controls.Add($numFlash)
New-Hint 'Use the figures shown on System Upgrade > System Disk.' $x 752 | Out-Null

$btnSave = New-Button 'Save settings' $x 776 330 $Paper $Ink
$btnSave.Height = 22
$btnSave.Font = $Small

$divider = New-Object Windows.Forms.Panel
$divider.SetBounds(374, 98, 1, 700)
$divider.BackColor = [Drawing.Color]::FromArgb(214, 208, 196)
$form.Controls.Add($divider)

# ---- run column
$rx = 396
$runLabel = New-Label 'RUN' $rx 98
$runLabel.ForeColor = $Amber

$btnTest = New-Button 'Test run' $rx 124 170 $Amber $Ink
$btnTest.FlatAppearance.BorderColor = $Amber
$btnReal = New-Button 'Real run' ($rx + 182) 124 150 $Paper $Danger
$btnReports = New-Button 'Open reports folder' ($rx + 516) 124 168 $Paper $Ink
$lblStatus = New-Hint 'Start with a test run. It shows what would be deleted and changes nothing.' $rx 166 680

$grid = New-Object Windows.Forms.DataGridView
$grid.SetBounds($rx, 190, 684, 190)
$grid.BackgroundColor = [Drawing.Color]::White
$grid.BorderStyle = 'FixedSingle'
$grid.AllowUserToAddRows = $false
$grid.AllowUserToResizeRows = $false
$grid.ReadOnly = $true
$grid.RowHeadersVisible = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.AutoSizeColumnsMode = 'Fill'
$grid.EnableHeadersVisualStyles = $false
$grid.ColumnHeadersDefaultCellStyle.BackColor = $Ink
$grid.ColumnHeadersDefaultCellStyle.ForeColor = [Drawing.Color]::White
$grid.ColumnHeadersDefaultCellStyle.Font = $Bold
$grid.ColumnHeadersHeight = 32
$grid.GridColor = [Drawing.Color]::FromArgb(230, 226, 218)
$grid.DefaultCellStyle.SelectionBackColor = [Drawing.Color]::FromArgb(236, 230, 216)
$grid.DefaultCellStyle.SelectionForeColor = $Ink
foreach ($c in 'Appliance', 'Node', 'Build', '/var before', '/var after', 'Freed', 'Logs archived', 'Result') { [void]$grid.Columns.Add($c, $c) }
$form.Controls.Add($grid)

New-Label 'Log archive folder (audit copy before delete)' $rx 392 520 | Out-Null
$tbArchive = New-Box $rx 413 520
New-Label 'Keep (days)' ($rx + 532) 392 152 | Out-Null
$numRetention = New-Object Windows.Forms.NumericUpDown
$numRetention.SetBounds(($rx + 532), 413, 152, 26); $numRetention.Minimum = $script:MinRetentionDays; $numRetention.Maximum = 3650
$form.Controls.Add($numRetention)
New-Hint "auto = Prod share for 10.150.x.x, Dev share for 10.9.x.x. Logs are never deleted unless copied there first." $rx 441 684 | Out-Null

New-Label 'Details' $rx 466 | Out-Null
$tbLog = New-Object Windows.Forms.TextBox
$tbLog.SetBounds($rx, 488, 684, 310)
$tbLog.Multiline = $true; $tbLog.ScrollBars = 'Vertical'; $tbLog.ReadOnly = $true
$tbLog.Font = New-Object Drawing.Font('Consolas', 9)
$tbLog.BackColor = [Drawing.Color]::FromArgb(250, 249, 246)
$tbLog.BorderStyle = 'FixedSingle'
$form.Controls.Add($tbLog)

# ---- wiring
function Split-List($text) { @($text -split '[,\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

$script:Folders = @()

function Show-Settings($s) {
    $tbHosts.Text = ($s.appliances -join "`r`n")
    $tbUser.Text = $s.username
    $cbProto.SelectedIndex = switch ($s.protocol) { 'https' { 1 } 'http' { 2 } default { 0 } }
    $script:Folders = @($s.cleanup_folders)
    $chkRunning.Checked = [bool]$s.keep_running_build
    $chkLogs.Checked = [bool]$s.clean_logs
    $chkNslog.Checked = [bool]$s.clean_nslog
    $numNslog.Value = [decimal][math]::Min(50, [math]::Max(3, [int]$s.nslog_keep))
    $chkBackup.Checked = [bool]$s.replace_backup
    $cbLevel.SelectedIndex = if ("$($s.backup_level)" -eq 'basic') { 1 } else { 0 }
    $tbKeepBuilds.Text = ($s.keep_builds -join ', ')
    $tbAlwaysKeep.Text = ($s.always_keep -join ', ')
    $numVar.Value = [decimal]$s.minimum_var_mb
    $numFlash.Value = [decimal]$s.minimum_flash_mb
    $tbArchive.Text = $s.archive_root
    $numRetention.Value = [decimal][math]::Min(3650, [math]::Max($script:MinRetentionDays, [int]$s.retention_days))
}

function Get-FormSettings {
    $s = Get-DefaultSettings
    $s.appliances = @(Split-List $tbHosts.Text)
    $s.username = $tbUser.Text.Trim()
    $s.protocol = @('auto', 'https', 'http')[[math]::Max(0, $cbProto.SelectedIndex)]
    if ($script:Folders.Count) { $s.cleanup_folders = @($script:Folders) }
    $s.keep_running_build = $chkRunning.Checked
    $s.clean_logs = $chkLogs.Checked
    $s.clean_nslog = $chkNslog.Checked
    $s.nslog_keep = [int]$numNslog.Value
    $s.replace_backup = $chkBackup.Checked
    $s.backup_level = @('full', 'basic')[[math]::Max(0, $cbLevel.SelectedIndex)]
    $s.keep_builds = @(Split-List $tbKeepBuilds.Text)
    $s.always_keep = @(Split-List $tbAlwaysKeep.Text)
    $s.minimum_var_mb = [int]$numVar.Value
    $s.minimum_flash_mb = [int]$numFlash.Value
    $s.archive_root = if ($tbArchive.Text.Trim()) { $tbArchive.Text.Trim() } else { 'auto' }
    $s.retention_days = [int]$numRetention.Value
    $s.archive_logs = $true    # the window always archives; -NoArchive exists only on the command line
    $s
}

function Add-ResultRow($r) {
    $i = $grid.Rows.Add($r.Appliance, $r.Node, $r.RunningBuild, (Format-MB $r.VarFreeBeforeMB),
        (Format-MB $r.VarFreeAfterMB), (Format-MB $r.FreedMB), $r.LogsArchived, $r.Result)
    $color = if ($r.Result -like 'PASS*') { $PassBg } elseif ($r.Result -like 'FAIL*') { $FailBg } else { $ErrBg }
    $grid.Rows[$i].DefaultCellStyle.BackColor = $color
}

function Start-Run([bool]$IsReal) {
    $s = Get-FormSettings
    $problem = Test-Settings $s
    if (-not $problem -and -not $s.username) { $problem = 'Enter the NetScaler username.' }
    if (-not $problem -and -not $tbPass.Text) { $problem = 'Enter the NetScaler password.' }
    if ($problem) {
        [void][Windows.Forms.MessageBox]::Show($problem, 'Check settings', 'OK', 'Warning')
        return
    }
    if ($IsReal) {
        $msg = "This will permanently delete the files listed as DELETE in a test run" +
            $(if ($s.replace_backup) { ' (after making a fresh backup)' } else { '' }) + ", on:`r`n`r`n" +
            ($s.appliances -join "`r`n") + "`r`n`r`nOld logs are copied to the log archive ($($s.archive_root)) first; any log that cannot be copied is kept." +
            "`r`nArchived logs older than $($s.retention_days) days are removed from the share.`r`n`r`nRun a test run first if you have not. Continue?"
        $answer = [Windows.Forms.MessageBox]::Show($msg, 'Confirm real run', 'YesNo', 'Warning', 'Button2')
        if ($answer -ne 'Yes') { return }
    }
    Save-Settings $s
    $grid.Rows.Clear(); $tbLog.Clear()
    foreach ($b in $btnTest, $btnReal, $btnSave) { $b.Enabled = $false }
    $form.Cursor = [Windows.Forms.Cursors]::WaitCursor
    $lblStatus.Text = if ($IsReal) { 'Real run in progress...' } else { 'Test run in progress. Nothing is being deleted.' }
    $lblStatus.ForeColor = $Ink
    try {
        $log = { param($m) $tbLog.AppendText("$m`r`n"); [System.Windows.Forms.Application]::DoEvents() }
        $csv = Invoke-Cleanup $s $s.username $tbPass.Text $IsReal $log { param($r) Add-ResultRow $r }
        $lblStatus.Text = "Done. Report saved to $csv"
        $lblStatus.ForeColor = $Muted
    }
    catch {
        $tbLog.AppendText("`r`nUnexpected error: $_`r`n")
        $lblStatus.Text = 'Stopped with an error. See details below.'
        $lblStatus.ForeColor = $Danger
    }
    finally {
        foreach ($b in $btnTest, $btnReal, $btnSave) { $b.Enabled = $true }
        $form.Cursor = [Windows.Forms.Cursors]::Default
    }
}

$btnTest.Add_Click({ Start-Run $false })
$btnReal.Add_Click({ Start-Run $true })
$btnSave.Add_Click({
    $s = Get-FormSettings
    $problem = Test-Settings $s
    if ($problem) { [void][Windows.Forms.MessageBox]::Show($problem, 'Check settings', 'OK', 'Warning'); return }
    Save-Settings $s
    $lblStatus.Text = 'Settings saved.'
})
$btnReports.Add_Click({
    New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
    Start-Process explorer.exe $ReportDir
})

# fonts already follow Windows display scaling (125%, 150%...); scale the layout to match
$g = $form.CreateGraphics()
$k = $g.DpiX / 96
$g.Dispose()
if ($k -ne 1) { $form.Scale((New-Object Drawing.SizeF($k, $k))) }
$area = [Windows.Forms.Screen]::PrimaryScreen.WorkingArea
if ($form.Height -gt $area.Height) { $form.Height = $area.Height }
if ($form.Width -gt $area.Width) { $form.Width = $area.Width }

try { Show-Settings (Read-Settings) }
catch {
    Show-Settings (Get-DefaultSettings)
    $lblStatus.Text = "Could not read saved settings, defaults loaded: $_"
}
$form.Add_Shown({ $form.Activate(); if ($tbHosts.Text) { $tbPass.Focus() } else { $tbHosts.Focus() } })
[void]$form.ShowDialog()