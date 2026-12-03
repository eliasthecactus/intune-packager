<#
.SYNOPSIS
    Intune Packager test harness. Installs a Win32 app package the way the Intune Management Extension
    does, checks the detection rules, uninstalls it and checks again.

.DESCRIPTION
    Copied to the test machine for every run (Windows PowerShell 5.1).
      start    (admin, over SSH)   unpack nothing yet, register and start a scheduled task as SYSTEM
      run      (SYSTEM, the task)  the actual test, writes progress.jsonl, state.json and result.json
      status   (admin, over SSH)   state plus progress lines from -Offset
      abort    (admin, over SSH)   stop the task and the install processes
      cleanup  (admin, over SSH)   remove the task, the unpacked content and the run folder
      user-step (the logged-on user) one part of a user-context test, started by "run" as a task
      screenshot (admin/SYSTEM)  PNG of the logged-on user's desktop for the live view (-Inline: as base64)

    Fidelity to Intune: commands run as SYSTEM in session 0, started from 32-bit cmd.exe in the
    package folder, so "powershell.exe" is the 32-bit one and System32/HKLM\SOFTWARE are redirected,
    like under the 32-bit IME. %SystemRoot%\Sysnative works as on real devices.
    Install behavior "user": install, detection and app start run as the logged-on user with a
    standard (filtered) token in the user's session, like the IME does for user-context apps.
    Restarts: when the return code or the restart behavior asks for one, the harness restarts
    Windows and continues after the boot (the task also has a startup trigger); a restart the
    installer does by itself is noticed the same way.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('start', 'run', 'status', 'abort', 'cleanup', 'user-step', 'screenshot')][string]$Action,
    [Parameter(Mandatory = $true)][string]$RunDir,
    [int]$Offset = 0,
    [ValidatePattern('^[a-z0-9-]{0,40}$')][string]$Part = '',
    [switch]$Inline
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$RunId = Split-Path $RunDir -Leaf
if ($RunId -notmatch '^[A-Za-z0-9_-]{4,64}$') { throw "invalid run folder $RunDir" }
$TaskPath = '\IntunePackager\'
$TaskName = "Test-$RunId"
$ContentDir = Join-Path $env:SystemRoot "IMECache\IPR-$RunId"
$ProgressFile = Join-Path $RunDir 'progress.jsonl'
$StateFile = Join-Path $RunDir 'state.json'
$ResultFile = Join-Path $RunDir 'result.json'
$PidFile = Join-Path $RunDir 'pids.txt'
$CheckpointFile = Join-Path $RunDir 'checkpoint.json'
$UserDir = Join-Path $RunDir 'user'     # the only folder the user-context parts may write to
$WorkDir = $RunDir                       # where detection scripts are written
$MaxRestarts = 3
$HarnessVersion = 3
$script:InUserContext = $false
$script:UserMode = $false
$script:User = $null
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Out-Json($obj) { [Console]::Out.WriteLine((ConvertTo-Json -InputObject $obj -Depth 10 -Compress)) }
function Write-Json($path, $obj) { [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $obj -Depth 10), $Utf8) }
function Step([string]$msg) { [IO.File]::AppendAllText($ProgressFile, $msg.Replace("`r", ' ').Replace("`n", ' ') + "`n", $Utf8) }
function Set-State([string]$state) { Write-Json $StateFile ([ordered]@{ state = $state; time = (Get-Date).ToString('o') }) }
function Get-State {
    if (Test-Path $StateFile) { return (Get-Content $StateFile -Raw | ConvertFrom-Json).state }
    return 'unknown'
}
function Get-Task { Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue }
function ConvertTo-Hash($Obj) {
    # JSON read back from disk is a PSCustomObject; the run adds keys, so turn the top level into a dictionary
    if ($null -eq $Obj -or $Obj -is [System.Collections.IDictionary]) { return $Obj }
    $h = [ordered]@{}
    foreach ($p in $Obj.PSObject.Properties) { $h[$p.Name] = $p.Value }
    return $h
}
function Read-Json([string]$Path) { return ConvertTo-Hash ([IO.File]::ReadAllText($Path, $Utf8) | ConvertFrom-Json) }
function Get-BootTime { return (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o') }
function Tail([string]$text, [int]$max = 4000) {
    if (-not $text) { return '' }
    if ($text.Length -le $max) { return $text }
    return '...' + $text.Substring($text.Length - $max)
}

# ------------------------------------------------------------------ processes
function Get-ProcessTree([int]$RootId) {
    $all = @(Get-CimInstance Win32_Process)
    $ids = New-Object System.Collections.Generic.List[int]
    $ids.Add($RootId)
    $added = $true
    while ($added) {
        $added = $false
        foreach ($p in $all) {
            if ($ids.Contains([int]$p.ParentProcessId) -and -not $ids.Contains([int]$p.ProcessId)) { $ids.Add([int]$p.ProcessId); $added = $true }
        }
    }
    return @($all | Where-Object { $ids.Contains([int]$_.ProcessId) } | ForEach-Object {
            [ordered]@{ pid = [int]$_.ProcessId; name = $_.Name; command_line = (Tail $_.CommandLine 500) } })
}

function Stop-Tree([int]$RootId) { & taskkill.exe /PID $RootId /T /F 2>&1 | Out-Null }

function Invoke-TestCommand([string]$CommandLine, [int]$Minutes) {
    # 32-bit cmd.exe like the 32-bit IME: child "powershell.exe" / System32 are redirected
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot 'SysWOW64\cmd.exe'
    $psi.Arguments = '/d /s /c "' + $CommandLine + '"'
    $psi.WorkingDirectory = $ContentDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = [Diagnostics.Process]::Start($psi)
    [IO.File]::WriteAllText($PidFile, [string]$p.Id, $Utf8)
    $stdout = $p.StandardOutput.ReadToEndAsync()
    $stderr = $p.StandardError.ReadToEndAsync()
    $exited = $p.WaitForExit([int]([Math]::Max(1, $Minutes) * 60000))
    $waiting = @()
    if (-not $exited) {
        $waiting = Get-ProcessTree $p.Id
        Stop-Tree $p.Id
        $p.WaitForExit(30000) | Out-Null
    }
    else { $p.WaitForExit() }
    $sw.Stop()
    Remove-Item $PidFile -ErrorAction SilentlyContinue
    $code = $null
    if ($exited) { $code = $p.ExitCode }
    $out = ''; $err = ''
    if ($stdout.Wait(5000)) { $out = $stdout.Result }
    if ($stderr.Wait(5000)) { $err = $stderr.Result }
    return [ordered]@{
        command = $CommandLine; exit_code = $code; timed_out = (-not $exited); duration_s = [int]$sw.Elapsed.TotalSeconds
        stdout_tail = (Tail $out); stderr_tail = (Tail $err); waiting_processes = $waiting
    }
}

function Get-CodeType($Code, $Codes) {
    if ($null -eq $Code) { return 'timeout' }
    $list = @($Codes | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) {
        $list = @(@{ code = 0; type = 'success' }, @{ code = 1707; type = 'success' }, @{ code = 3010; type = 'softReboot' },
            @{ code = 1641; type = 'hardReboot' }, @{ code = 1618; type = 'retry' })
    }
    foreach ($c in $list) { if ([long]$c.code -eq [long]$Code) { return [string]$c.type } }
    return 'failed'
}

function Test-Ok([string]$Type) { return @('success', 'softReboot', 'hardReboot') -contains $Type }

# ------------------------------------------------------------------ app start
function Get-LoaderError($Code) {
    # Exit codes of a process that could not load: missing DLLs, missing .NET, wrong architecture
    if ($null -eq $Code) { return $null }
    $i = [int64]$Code
    if ($i -lt 0) { $i += 4294967296 }
    switch ('0x{0:X8}' -f $i) {
        '0xC0000135' { return 'a required DLL was not found (STATUS_DLL_NOT_FOUND), usually a missing runtime such as the Visual C++ Redistributable' }
        '0xC06D007E' { return 'a delay-loaded DLL was not found, usually a missing runtime' }
        '0xC0000139' { return 'an entry point was not found in a DLL (STATUS_ENTRYPOINT_NOT_FOUND), the installed runtime is probably too old' }
        '0xC000007B' { return 'invalid image format (STATUS_INVALID_IMAGE_FORMAT), a 32/64-bit mismatch of the app and one of its DLLs' }
        '0xC0000142' { return 'a DLL failed to initialise (STATUS_DLL_INIT_FAILED)' }
        '0xC0150002' { return 'side-by-side configuration error (STATUS_SXS_CANT_GEN_ACTCTX), usually a missing Visual C++ runtime' }
        '0x80008096' { return '.NET: the required framework is not installed (FrameworkMissingFailure)' }
        '0x80008083' { return '.NET: the .NET host is missing (CoreHostLibMissingFailure), .NET is not installed' }
        '0x80008081' { return '.NET: the .NET host failed (InvalidArgFailure)' }
        default { return $null }
    }
}

function Get-LoaderEvents([datetime]$Since) {
    # "The code execution cannot proceed because X.dll was not found" ends up as an Application Popup event,
    # also when the dialog would appear on the hidden session 0 desktop.
    $events = @()
    $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Application Popup'; StartTime = $Since } -ErrorAction SilentlyContinue)
    $events += @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'SideBySide', 'Application Error', '.NET Runtime'; Level = 1, 2; StartTime = $Since } -ErrorAction SilentlyContinue)
    return @($events | Where-Object { $null -ne $_ } | Select-Object -First 5 |
            ForEach-Object { "$($_.ProviderName): " + (Tail (($_.Message -replace '\s+', ' ').Trim()) 400) })
}

function Invoke-SmokeTest($Smoke) {
    # Starts the installed app for a few seconds as SYSTEM and looks for loader errors
    $path = [Environment]::ExpandEnvironmentVariables([string]$Smoke.path)
    $seconds = 15
    if ($Smoke.seconds) { $seconds = [Math]::Min(120, [Math]::Max(3, [int]$Smoke.seconds)) }
    $r = [ordered]@{ path = $path; started = $false; ok = $false; still_running = $false; ran_s = 0; exit_code = $null; problem = $null; loader_events = @() }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $r.problem = 'the file does not exist after the install'; return $r }
    $since = (Get-Date).AddSeconds(-2)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $path
    $psi.Arguments = [string]$Smoke.arguments
    $psi.WorkingDirectory = Split-Path -Parent $path
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try { $p = [Diagnostics.Process]::Start($psi); $r.started = $true }
    catch { $r.problem = "could not start: $($_.Exception.Message)"; return $r }
    if ($p.WaitForExit($seconds * 1000)) {
        $r.exit_code = $p.ExitCode
        $r.problem = Get-LoaderError $p.ExitCode
    }
    else {
        $r.still_running = $true
        Stop-Tree $p.Id
    }
    $r.ran_s = [int]$sw.Elapsed.TotalSeconds
    Start-Sleep -Seconds 2  # give the event log a moment
    $r.loader_events = @(Get-LoaderEvents $since)
    $r.ok = (-not $r.problem) -and ($r.loader_events.Count -eq 0)
    return $r
}

# ------------------------------------------------------------------ detection
function ConvertTo-Version([string]$Text) {
    $parts = @(($Text -replace '[^0-9.]', '').Split('.') | Where-Object { $_ -ne '' } | Select-Object -First 4)
    if ($parts.Count -eq 0) { return $null }
    while ($parts.Count -lt 4) { $parts += '0' }
    try { return [version]($parts -join '.') } catch { return $null }
}

function Compare-Values($Actual, [string]$Operator, $Expected) {
    if ($null -eq $Actual) { return $false }
    $c = 0
    if ($Actual -is [version]) { $c = $Actual.CompareTo($Expected) }
    elseif ($Actual -is [string]) { $c = [string]::Compare($Actual, [string]$Expected, $true) }
    else { $c = ([double]$Actual).CompareTo([double]$Expected) }
    switch ($Operator) {
        'equals' { return $c -eq 0 }
        'notEqual' { return $c -ne 0 }
        'greaterThan' { return $c -gt 0 }
        'greaterThanOrEqual' { return $c -ge 0 }
        'lessThan' { return $c -lt 0 }
        'lessThanOrEqual' { return $c -le 0 }
        default { return $c -eq 0 }
    }
}

function Expand-DetectionPath([string]$Path, [bool]$Wow) {
    $p = $Path
    if ($Wow) {
        # "Associated with a 32-bit app on 64-bit clients": variables expand like in a 32-bit process
        $p = $p -replace '(?i)%ProgramFiles%', '%ProgramFiles(x86)%' -replace '(?i)%CommonProgramFiles%', '%CommonProgramFiles(x86)%'
        $p = $p -replace '(?i)%SystemRoot%\\System32', '%SystemRoot%\SysWOW64' -replace '(?i)%windir%\\System32', '%windir%\SysWOW64'
    }
    return [Environment]::ExpandEnvironmentVariables($p)
}

function Test-MsiRule($Rule) {
    $code = [string]$Rule.msi_product_code
    $installed = $false; $version = $null
    try {
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $state = $wi.GetType().InvokeMember('ProductState', 'GetProperty', $null, $wi, @($code))
        $installed = ($state -eq 5)
        if ($installed) { $version = $wi.GetType().InvokeMember('ProductInfo', 'GetProperty', $null, $wi, @($code, 'VersionString')) }
    }
    catch {
        foreach ($view in 'Registry64', 'Registry32') {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
            $k = $base.OpenSubKey("SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$code")
            if ($k) { $installed = $true; $version = $k.GetValue('DisplayVersion') }
        }
    }
    $detected = $installed
    $detail = if ($installed) { "MSI $code installed, version $version" } else { "MSI $code not installed" }
    if ($installed -and $Rule.msi_product_version) {
        $op = if ($Rule.msi_version_operator) { [string]$Rule.msi_version_operator } else { 'greaterThanOrEqual' }
        $detected = Compare-Values (ConvertTo-Version $version) $op (ConvertTo-Version $Rule.msi_product_version)
        $detail += "; required $op $($Rule.msi_product_version)"
    }
    return @($detected, $detail)
}

function Test-FileRule($Rule) {
    $wow = [bool]$Rule.check_32bit_on_64bit
    $dir = Expand-DetectionPath ([string]$Rule.path) $wow
    $full = Join-Path $dir ([string]$Rule.file_or_folder)
    $exists = Test-Path -LiteralPath $full
    $method = [string]$Rule.file_method
    switch ($method) {
        'exists' { return @($exists, "$full exists: $exists") }
        'doesNotExist' { return @((-not $exists), "$full exists: $exists") }
    }
    if (-not $exists) { return @($false, "$full not found") }
    $item = Get-Item -LiteralPath $full -Force
    $actual = $null; $expected = $null
    switch ($method) {
        'version' {
            $vi = $item.VersionInfo
            $actual = ConvertTo-Version "$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
            $expected = ConvertTo-Version $Rule.value
        }
        'dateModified' { $actual = $item.LastWriteTimeUtc.Ticks; $expected = ([datetime]::Parse($Rule.value)).ToUniversalTime().Ticks }
        'dateCreated' { $actual = $item.CreationTimeUtc.Ticks; $expected = ([datetime]::Parse($Rule.value)).ToUniversalTime().Ticks }
        'sizeInMB' { $actual = [double]$item.Length / 1MB; $expected = [double]$Rule.value }
        default { return @($false, "unknown file method '$method'") }
    }
    return @((Compare-Values $actual ([string]$Rule.operator) $expected), "$full $method = $actual, required $($Rule.operator) $($Rule.value)")
}

function Test-RegistryRule($Rule) {
    $path = [string]$Rule.key_path
    $hives = @{ 'HKEY_LOCAL_MACHINE' = 'LocalMachine'; 'HKLM' = 'LocalMachine'; 'HKEY_CLASSES_ROOT' = 'ClassesRoot'; 'HKCR' = 'ClassesRoot';
        'HKEY_USERS' = 'Users'; 'HKU' = 'Users'; 'HKEY_CURRENT_USER' = 'CurrentUser'; 'HKCU' = 'CurrentUser' }
    $hiveName, $sub = $path.Split('\', 2)
    $hive = $hives[$hiveName.ToUpper()]
    if (-not $hive) { return @($false, "unknown hive in $path") }
    if ($hive -eq 'CurrentUser' -and -not $script:InUserContext) {
        return @($false, 'HKEY_CURRENT_USER is checked as SYSTEM here, like Intune does for apps with install behavior System: such a rule never sees a per-user install. Use HKLM, or install behavior User.')
    }
    $view = if ($Rule.check_32bit_on_64bit) { 'Registry32' } else { 'Registry64' }
    $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view).OpenSubKey($sub)
    $name = [string]$Rule.value_name
    $hasValue = $false; $value = $null
    if ($key -and $name) {
        $match = @($key.GetValueNames() | Where-Object { $_ -ieq $name })
        if ($match.Count -gt 0) { $hasValue = $true; $value = $key.GetValue($match[0]) }
    }
    $present = if ($name) { $hasValue } else { [bool]$key }
    $label = if ($name) { "$path\$name ($view)" } else { "$path ($view)" }
    $method = [string]$Rule.registry_method
    switch ($method) {
        'exists' { return @($present, "$label exists: $present") }
        'doesNotExist' { return @((-not $present), "$label exists: $present") }
    }
    if (-not $present) { return @($false, "$label not found") }
    $actual = $null; $expected = $null
    switch ($method) {
        'string' { $actual = [string]$value; $expected = [string]$Rule.value }
        'integer' { $actual = [double]$value; $expected = [double]$Rule.value }
        'version' { $actual = ConvertTo-Version ([string]$value); $expected = ConvertTo-Version $Rule.value }
        default { return @($false, "unknown registry method '$method'") }
    }
    return @((Compare-Values $actual ([string]$Rule.operator) $expected), "$label = $value, required $($Rule.operator) $($Rule.value)")
}

function Test-ScriptRule($Rule, [int]$Index) {
    $file = Join-Path $WorkDir "detect-$Index.ps1"
    [IO.File]::WriteAllText($file, [string]$Rule.script_content, (New-Object System.Text.UTF8Encoding $true))
    $ps = if ($Rule.run_as_32bit) { 'SysWOW64' } else { 'System32' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path $env:SystemRoot "$ps\WindowsPowerShell\v1.0\powershell.exe"
    $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$file`""
    $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEndAsync()
    if (-not $p.WaitForExit(300000)) { Stop-Tree $p.Id; return @($false, 'detection script timed out after 5 minutes') }
    $text = $out.Result.Trim()
    $detected = ($p.ExitCode -eq 0 -and $text.Length -gt 0)
    return @($detected, "exit $($p.ExitCode), output: $(Tail $text 300)")
}

function Test-Detection($Rules) {
    $results = @(); $all = $true; $i = 0
    foreach ($rule in @($Rules | Where-Object { $null -ne $_ })) {
        $i++
        try {
            switch ([string]$rule.type) {
                'msi' { $r = Test-MsiRule $rule }
                'file' { $r = Test-FileRule $rule }
                'registry' { $r = Test-RegistryRule $rule }
                'script' { $r = Test-ScriptRule $rule $i }
                default { $r = @($false, "unknown rule type '$($rule.type)'") }
            }
        }
        catch { $r = @($false, "error: $($_.Exception.Message)") }
        $results += , ([ordered]@{ index = $i; type = [string]$rule.type; detected = [bool]$r[0]; detail = [string]$r[1] })
        if (-not $r[0]) { $all = $false }
    }
    if ($i -eq 0) { $all = $false }
    return [ordered]@{ detected = $all; rules = $results }
}

# ------------------------------------------------------------------ snapshots
function Get-ArpEntries([string]$Sid) {
    $list = @()
    $keys = @()
    foreach ($view in 'Registry64', 'Registry32') {
        $keys += , @($view, [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view).OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'))
    }
    if ($Sid) {  # per-user installs register in the user's hive
        $keys += , @('User', [Microsoft.Win32.Registry]::Users.OpenSubKey("$Sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
    }
    foreach ($pair in $keys) {
        $view, $key = $pair
        if (-not $key) { continue }
        foreach ($name in $key.GetSubKeyNames()) {
            $k = $key.OpenSubKey($name)
            $display = $k.GetValue('DisplayName')
            if (-not $display) { continue }
            $list += , ([ordered]@{ id = "$view|$name"; name = [string]$display; version = [string]$k.GetValue('DisplayVersion');
                    publisher = [string]$k.GetValue('Publisher'); uninstall = [string]$k.GetValue('UninstallString'); per_user = ($view -eq 'User') })
        }
    }
    return $list
}

function Get-Snapshot([string]$Sid) {
    return [ordered]@{ arp = @(Get-ArpEntries $Sid); services = @(Get-Service | ForEach-Object { $_.Name }) }
}

function Compare-Snapshots($Before, $After) {
    $ids = @{}; foreach ($e in $Before.arp) { $ids[$e.id] = $true }
    $svc = @{}; foreach ($s in $Before.services) { $svc[$s] = $true }
    return [ordered]@{
        arp_added      = @($After.arp | Where-Object { -not $ids.ContainsKey($_.id) })
        services_added = @($After.services | Where-Object { -not $svc.ContainsKey($_) })
    }
}

function Save-Logs([datetime]$Since, [string[]]$Extra = @()) {
    $dest = Join-Path $RunDir 'logs'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    $total = 0; $names = @()
    $sources = @((Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemRoot 'SystemTemp'), $ContentDir) + @($Extra | Where-Object { $_ })
    foreach ($src in $sources) {
        if (-not (Test-Path $src)) { continue }
        Get-ChildItem -Path $src -Recurse -File -Include *.log, *.txt -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.Length -lt 20MB } | ForEach-Object {
                if ($total + $_.Length -gt 50MB) { return }
                $target = Join-Path $dest $_.Name
                if (Test-Path $target) { $target = Join-Path $dest ("{0}-{1}" -f [guid]::NewGuid().ToString('N').Substring(0, 6), $_.Name) }
                Copy-Item -LiteralPath $_.FullName -Destination $target -ErrorAction SilentlyContinue
                $total += $_.Length; $names += (Split-Path $target -Leaf)
            }
    }
    $zip = Join-Path $RunDir 'logs.zip'
    Remove-Item $zip -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::CreateFromDirectory($dest, $zip)
    return $names
}

# ------------------------------------------------------------------ user context
function Get-LoggedOnUser {
    # The user of the console session: the IME installs user-context apps for that user
    $name = $null
    try { $name = (Get-CimInstance Win32_ComputerSystem).UserName } catch { }
    if (-not $name) {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue)) {
            $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($o -and $o.User) { $name = "$($o.Domain)\$($o.User)"; break }
        }
    }
    if (-not $name) { return $null }
    $sid = (New-Object Security.Principal.NTAccount $name).Translate([Security.Principal.SecurityIdentifier]).Value
    $admin = $false
    try { $admin = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { $_.SID.Value -eq $sid }).Count -gt 0 } catch { }
    $home_ = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid" -ErrorAction SilentlyContinue).ProfileImagePath
    return [ordered]@{ name = $name; sid = $sid; admin = $admin; profile = [string]$home_ }
}

function Wait-LoggedOnUser([int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ($true) {
        $u = Get-LoggedOnUser
        if ($u) { return $u }
        if ((Get-Date) -gt $deadline) { return $null }
        Start-Sleep -Seconds 5
    }
}

function Grant-UserAccess($User) {
    New-Item -ItemType Directory -Force -Path $UserDir | Out-Null
    $who = "*$($User.sid)"
    & icacls.exe $RunDir /grant "${who}:(OI)(CI)RX" /T /C /Q | Out-Null
    & icacls.exe $UserDir /grant "${who}:(OI)(CI)M" /T /C /Q | Out-Null
    & icacls.exe $ContentDir /grant "${who}:(OI)(CI)RX" /T /C /Q | Out-Null
}

function Stop-UserParts {
    foreach ($t in @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "User-$RunId-*" })) {
        Stop-ScheduledTask -TaskPath $TaskPath -TaskName $t.TaskName -ErrorAction SilentlyContinue
    }
    $userPids = Join-Path $UserDir 'pids.txt'
    if (Test-Path $userPids) { Stop-Tree ([int](Get-Content $userPids -Raw)) }
}

function Invoke-UserPart([string]$Name, [int]$Minutes) {
    # One part of the test as the logged-on user: a task with the user's standard token in the user's session
    $out = Join-Path $UserDir "$Name.json"
    Remove-Item $out -ErrorAction SilentlyContinue
    $task = "User-$RunId-$Name"
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $arg = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action user-step -RunDir `"$RunDir`" -Part $Name"
    $cwd = if (Test-Path $ContentDir) { $ContentDir } else { $UserDir }
    $taskAction = New-ScheduledTaskAction -Execute $ps -Argument $arg -WorkingDirectory $cwd
    $principal = New-ScheduledTaskPrincipal -UserId $script:User.name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes ($Minutes + 10)) -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskPath $TaskPath -TaskName $task -Action $taskAction -Principal $principal -Settings $settings -Force | Out-Null
    try {
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $task
        $started = Get-Date
        while (-not (Test-Path $out)) {
            Start-Sleep -Seconds 2
            if ((Get-Date) -gt $started.AddMinutes($Minutes)) {
                Stop-UserParts
                throw "the part '$Name' as $($script:User.name) did not finish within $Minutes minutes"
            }
            $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $task -ErrorAction SilentlyContinue
            if ($t -and $t.State -ne 'Running' -and ((Get-Date) - $started).TotalSeconds -gt 15) {
                Start-Sleep -Seconds 3
                if (Test-Path $out) { break }
                $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $task
                throw ("the part '$Name' as $($script:User.name) ended without a result (task result 0x{0:X})" -f $info.LastTaskResult)
            }
        }
        $r = Read-Json $out
        if ($r.Contains('error') -and $r.Count -eq 1) { throw "the part '$Name' as $($script:User.name) failed: $($r.error)" }
        return $r
    }
    finally { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
}

# Each part runs as SYSTEM, or as the user for install behavior "user"
function Get-ContextLabel { if ($script:UserMode) { return "as $($script:User.name)" } return 'as SYSTEM' }

function Invoke-Part([string]$Name, [string]$CommandLine, [int]$Minutes) {
    if ($script:UserMode) { return Invoke-UserPart $Name ($Minutes + 3) }
    return Invoke-TestCommand $CommandLine $Minutes
}

function Get-Detection([string]$Label) {
    if ($script:UserMode) { return Invoke-UserPart "detect-$Label" 10 }
    return Test-Detection $script:Spec.detection_rules
}

function Start-Smoke {
    if (-not $script:UserMode) { return Invoke-SmokeTest $script:Spec.smoke_test }
    $since = (Get-Date).AddSeconds(-2)
    $s = Invoke-UserPart 'smoke' 5
    $s.loader_events = @(Get-LoaderEvents $since)  # the event log is read as SYSTEM
    $s.ok = (-not $s.problem) -and ($s.loader_events.Count -eq 0)
    return $s
}

# ------------------------------------------------------------------ restarts
function Save-Checkpoint($CP, $R, [string]$Phase) {
    $CP.phase = $Phase
    $CP.result = $R
    Write-Json $CheckpointFile $CP
}

function Get-RestartReason($Cmd) {
    # Whether Intune would restart the device after this command: return code plus restart behavior
    $type = [string]$Cmd.interpreted
    switch ([string]$script:Spec.device_restart_behavior) {
        'suppress' { return $null }
        'force' { if (Test-Ok $type) { return 'restart behavior "Intune will force a mandatory device restart"' } }
        default { if (@('softReboot', 'hardReboot') -contains $type) { return "exit code $($Cmd.exit_code) = $type" } }
    }
    return $null
}

function Restart-ForTest($CP, $R, [string]$Phase, [string]$Why) {
    $CP.restarts = [int]$CP.restarts + 1
    $CP.restart_reason = $Why
    $CP.boot = Get-BootTime
    Save-Checkpoint $CP $R $Phase
    Set-State 'rebooting'
    Step "Restarting Windows ($Why); the test continues after the boot"
    & shutdown.exe /r /t 5 /f /d p:4:2 /c 'Intune Packager test' 2>&1 | Out-Null
}

function Invoke-CommandStep($CP, $R, [string]$Key, [string]$CommandLine, [int]$Minutes) {
    # Runs the install or the uninstall. Returns $true when Windows restarts (the run continues after the boot).
    $CP.boot = Get-BootTime
    Save-Checkpoint $CP $R "${Key}ing"
    Step "Running the $Key $(Get-ContextLabel) (timeout $Minutes min): $CommandLine"
    $c = ConvertTo-Hash (Invoke-Part $Key $CommandLine $Minutes)
    $c.interpreted = Get-CodeType $c.exit_code $script:Spec.return_codes
    $R[$Key] = $c
    if ($c.timed_out) {
        $R.issues += "The $Key did not finish within $Minutes minutes. It probably waits for input (not silent) or a dialog" +
            $(if ($script:UserMode) { '.' } else { ' in session 0.' })
    }
    elseif (-not (Test-Ok $c.interpreted)) { $R.issues += "The $Key ended with exit code $($c.exit_code) ($($c.interpreted))." }
    Save-Checkpoint $CP $R "$Key-returned"
    Step "The $Key finished: exit $($c.exit_code) ($($c.interpreted)) after $($c.duration_s) s"
    Step "Checking detection after the $Key"
    $R["detection_after_$Key"] = Get-Detection "after-$Key"
    $why = Get-RestartReason $c
    if ($why -and [int]$CP.restarts -lt $MaxRestarts) { Restart-ForTest $CP $R "$Key-restart" $why; return $true }
    if ($why) { $R.notes += "Not restarted after the $Key ($why): the limit of $MaxRestarts restarts per test is reached." }
    elseif (@('softReboot', 'hardReboot') -contains $c.interpreted) {
        $R.notes += "The $Key asked for a restart, but with the restart behavior ""No specific action"" Intune does not restart, so the test did not either."
    }
    return $false
}

function Resume-Run($CP, $R) {
    # The run starts again from a checkpoint: the startup task after a restart. Returns the next phase.
    $phase = [string]$CP.phase
    if ((Get-BootTime) -eq [string]$CP.boot) { throw "The test harness stopped unexpectedly (phase $phase)." }
    $key = $phase -replace '(ing|-returned|-restart)$', ''
    if (@('install', 'uninstall') -notcontains $key) { throw "Windows restarted at an unexpected point of the test (phase $phase)." }
    if ($phase -notlike '*-restart') { $CP.restarts = [int]$CP.restarts + 1 }
    if ([int]$CP.restarts -gt $MaxRestarts + 1) { throw 'Windows keeps restarting, the test was stopped.' }
    Step "Windows has restarted; continuing the test"
    Start-Sleep -Seconds 20
    if ($script:UserMode) {
        $u = Wait-LoggedOnUser 600
        if (-not $u) { throw 'No user logged on within 10 minutes after the restart (user-context tests need autologon).' }
        $script:User = $u
    }
    $behavior = [string]$script:Spec.device_restart_behavior
    $allowed = 'Intune only expects that with the restart behavior "App install may force a device restart"; otherwise suppress the restart (e.g. /norestart, REBOOT=ReallySuppress) and let the return code (3010) ask for it.'
    if ($phase -like '*ing') {
        $R[$key] = [ordered]@{ command = [string]$script:Spec."${key}_command"; exit_code = $null; timed_out = $false; duration_s = $null;
            interpreted = 'restarted'; restarted_by_installer = $true; stdout_tail = ''; stderr_tail = ''; waiting_processes = @() }
        $R.restarts += "during the $key, by the installer"
        if ($behavior -eq 'allow') { $R.notes += "The $key restarted Windows by itself, which the restart behavior allows." }
        else { $R.issues += "The $key restarted Windows by itself before it returned an exit code. $allowed" }
    }
    elseif ($phase -like '*-returned') {
        $c = $R[$key]
        $R.restarts += "after the $key, by the installer (exit code $($c.exit_code))"
        if ($c.interpreted -eq 'hardReboot' -or $behavior -eq 'allow') { $R.notes += "The $key restarted Windows itself after returning $($c.exit_code)." }
        else { $R.issues += "The $key returned $($c.exit_code) ($($c.interpreted)) and then restarted Windows by itself. $allowed" }
    }
    else { $R.restarts += "after the $key ($([string]$CP.restart_reason))" }
    Step 'Checking detection after the restart'
    $R["detection_after_${key}_restart"] = Get-Detection "after-$key-restart"
    return "${key}ed"
}

# ------------------------------------------------------------------ the test
function Invoke-Run {
    $script:Spec = Get-Content (Join-Path $RunDir 'spec.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $script:UserMode = ([string]$Spec.install_behavior -eq 'user')
    $minutes = 60
    if ($Spec.max_install_minutes) { $minutes = [int]$Spec.max_install_minutes }
    if (Test-Path $CheckpointFile) {
        $CP = Read-Json $CheckpointFile
        $R = ConvertTo-Hash $CP.result
        if ($CP.user) { $script:User = ConvertTo-Hash $CP.user }
        $R.issues = @($R.issues); $R.notes = @($R.notes); $R.restarts = @($R.restarts)
        Set-State 'running'
        $phase = Resume-Run $CP $R
    }
    else {
        Set-State 'running'
        $os = Get-CimInstance Win32_OperatingSystem
        $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $R = [ordered]@{
            harness_version = $HarnessVersion; started = (Get-Date).ToString('o'); computer = $env:COMPUTERNAME
            os = "$($os.Caption) $($cv.DisplayVersion) (build $($cv.CurrentBuild).$($cv.UBR))"
            context = $(if ($UserMode) { 'user' } else { 'system' }); issues = @(); notes = @(); restarts = @()
        }
        $CP = [ordered]@{ phase = 'new'; restarts = 0; boot = Get-BootTime; user = $null; before = $null; restart_reason = $null; result = $null }
        $phase = 'new'
    }
    $sid = $null

    while ($phase -ne 'end') {
        if ($script:User) { $sid = $script:User.sid }
        switch ($phase) {
            'new' {
                Step 'Unpacking the package content'
                if (Test-Path $ContentDir) { Remove-Item $ContentDir -Recurse -Force }
                New-Item -ItemType Directory -Force -Path $ContentDir | Out-Null
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $RunDir 'package.zip'), $ContentDir)
                if ($UserMode) {
                    Step 'Looking for the logged-on user (install behavior User)'
                    $u = Wait-LoggedOnUser 300
                    if (-not $u) { throw 'No user is logged on. User-context installs need a logged-on user on the test machine (e.g. autologon of a standard user).' }
                    $script:User = $u; $CP.user = $u; $sid = $u.sid
                    Grant-UserAccess $u
                    $R.user = [ordered]@{ name = $u.name; admin = $u.admin }
                    if ($u.admin) { $R.notes += "The logged-on user $($u.name) is a local administrator. The commands ran without elevation, as for a standard user." }
                }
                $CP.before = Get-Snapshot $sid
                Step "Checking detection before the install $(Get-ContextLabel)"
                $R.detection_before = Get-Detection 'before'
                if ($R.detection_before.detected) {
                    $R.issues += 'The app was already detected before the install: the machine is not clean, results are not reliable.'
                }
                $phase = 'install'
            }
            'install' {
                if (Invoke-CommandStep $CP $R 'install' ([string]$Spec.install_command) $minutes) { return }
                $phase = 'installed'
            }
            'installed' {
                $now = $R.detection_after_install_restart
                if ($null -eq $now) { $now = $R.detection_after_install }
                $detected = [bool]($now -and $now.detected)
                if (-not $detected) {
                    $R.issues += 'The detection rules do not detect the app after the install' +
                        $(if ($R.detection_after_install_restart) { ' and the restart' }) + '. Intune would report the install as failed.'
                }
                elseif ($R.detection_after_install -and -not $R.detection_after_install.detected) {
                    $R.notes += 'The app was detected only after the restart. Intune checks detection right after the install, so it can report the install as failed until it checks again after the restart.'
                }
                if ($Spec.smoke_test -and $Spec.smoke_test.path -and $detected) {
                    Step "Starting the app $(Get-ContextLabel) for a few seconds: $($Spec.smoke_test.path)"
                    $smoke = Start-Smoke
                    $R.smoke_test = $smoke
                    if (-not $smoke.ok) {
                        $why = @($smoke.problem) + @($smoke.loader_events) | Where-Object { $_ }
                        $R.issues += 'The app does not start properly: ' + ($why -join ' | ')
                    }
                    elseif (-not $smoke.still_running) {
                        $R.notes += "The app exited by itself after $($smoke.ran_s) s with exit code $($smoke.exit_code) (no loader error)."
                    }
                    Step $(if ($smoke.ok) { "App start: OK ($(if ($smoke.still_running) { 'still running' } else { "exit $($smoke.exit_code)" }) after $($smoke.ran_s) s)" } else { "App start failed: $($smoke.problem)" })
                }
                $R.changes_after_install = Compare-Snapshots $CP.before (Get-Snapshot $sid)
                if ($Spec.uninstall_command) { $phase = 'uninstall' }
                else { $R.notes += 'No uninstall command, uninstall not tested.'; $phase = 'finish' }
            }
            'uninstall' {
                if (Invoke-CommandStep $CP $R 'uninstall' ([string]$Spec.uninstall_command) $minutes) { return }
                $phase = 'uninstalled'
            }
            'uninstalled' {
                $now = $R.detection_after_uninstall_restart
                if ($null -eq $now) { $now = $R.detection_after_uninstall }
                if ($now -and $now.detected) {
                    $R.issues += 'The app is still detected after the uninstall' +
                        $(if ($R.detection_after_uninstall_restart) { ' and the restart' }) + '. Intune would report the uninstall as failed.'
                }
                elseif ($R.detection_after_uninstall -and $R.detection_after_uninstall.detected) {
                    $R.notes += 'The app was gone only after the restart. Intune checks detection right after the uninstall, so it can report the uninstall as failed until it checks again.'
                }
                $R.leftovers_after_uninstall = Compare-Snapshots $CP.before (Get-Snapshot $sid)
                if (@($R.leftovers_after_uninstall.arp_added).Count -gt 0) {
                    $R.notes += 'Programs list still has entries after the uninstall: ' + ((@($R.leftovers_after_uninstall.arp_added) | ForEach-Object { $_.name }) -join ', ')
                }
                $phase = 'finish'
            }
            'finish' {
                Step 'Collecting logs'
                $extra = @()
                if ($script:User -and $script:User.profile) { $extra += Join-Path $script:User.profile 'AppData\Local\Temp' }
                $R.logs = @(Save-Logs ([datetime]$R.started) $extra)
                $R.passed = (@($R.issues).Count -eq 0)
                $R.finished = (Get-Date).ToString('o')
                Write-Json $ResultFile $R
                Remove-Item $CheckpointFile -ErrorAction SilentlyContinue
                Step $(if ($R.passed) { 'Test passed' } else { "Test found $(@($R.issues).Count) problem(s)" })
                Set-State 'done'
                $phase = 'end'
            }
            default { throw "unknown phase $phase" }
        }
    }
}

# ------------------------------------------------------------------ actions
switch ($Action) {
    'start' {
        foreach ($f in 'spec.json', 'package.zip') { if (-not (Test-Path (Join-Path $RunDir $f))) { throw "$f is missing in $RunDir" } }
        Remove-Item $ProgressFile, $StateFile, $ResultFile, $CheckpointFile -ErrorAction SilentlyContinue
        Set-State 'starting'
        if (Get-Task) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false }
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action run -RunDir `"$RunDir`""
        $taskAction = New-ScheduledTaskAction -Execute $ps -Argument $arg -WorkingDirectory $RunDir
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        # The startup trigger continues the test after a restart (see Resume-Run)
        $trigger = New-ScheduledTaskTrigger -AtStartup
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $taskAction -Principal $principal -Settings $settings `
            -Trigger $trigger -Force | Out-Null
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
        Out-Json ([ordered]@{ started = $true; task = "$TaskPath$TaskName" })
    }
    'run' {
        if (@('done', 'failed', 'aborted') -contains (Get-State)) { return }  # startup trigger after the test ended
        try { Invoke-Run }
        catch {
            $msg = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
            Step "Test harness error: $msg"
            Write-Json $ResultFile ([ordered]@{ harness_version = $HarnessVersion; passed = $false; error = $msg; issues = @("Test harness error: $msg") })
            Set-State 'failed'
        }
    }
    'user-step' {
        # Runs as the logged-on user; may only write to the user folder
        $script:InUserContext = $true
        $WorkDir = $UserDir
        $PidFile = Join-Path $UserDir 'pids.txt'
        $out = Join-Path $UserDir "$Part.json"
        try {
            $spec = Get-Content (Join-Path $RunDir 'spec.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            $minutes = 60
            if ($spec.max_install_minutes) { $minutes = [int]$spec.max_install_minutes }
            switch -Regex ($Part) {
                '^install$' { $r = Invoke-TestCommand ([string]$spec.install_command) $minutes }
                '^uninstall$' { $r = Invoke-TestCommand ([string]$spec.uninstall_command) $minutes }
                '^detect-' { $r = Test-Detection $spec.detection_rules }
                '^smoke$' { $r = Invoke-SmokeTest $spec.smoke_test }
                '^screen$' {
                    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
                    $b = [System.Windows.Forms.SystemInformation]::VirtualScreen
                    $bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
                    $g = [System.Drawing.Graphics]::FromImage($bmp)
                    $g.CopyFromScreen($b.Left, $b.Top, 0, 0, $bmp.Size)
                    $file = Join-Path $UserDir 'screen.png'
                    $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
                    $g.Dispose(); $bmp.Dispose()
                    $r = [ordered]@{ file = $file; width = $b.Width; height = $b.Height }
                }
                default { throw "unknown part '$Part'" }
            }
        }
        catch { $r = [ordered]@{ error = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" } }
        Write-Json "$out.tmp" $r
        Move-Item -LiteralPath "$out.tmp" -Destination $out -Force
    }
    'screenshot' {
        # The SYSTEM account cannot see the console, so a task in the logged-on user's session takes the picture.
        # Only while a test runs: its task folder and run folder exist.
        $u = Get-LoggedOnUser
        if (-not $u) { Out-Json ([ordered]@{ ok = $false; reason = 'no user logged on' }); return }
        if (-not (Test-Path $RunDir)) { Out-Json ([ordered]@{ ok = $false; reason = 'no test running' }); return }
        $script:User = $u
        if (-not (Test-Path $UserDir)) { Grant-UserAccess $u }
        try {
            $r = Invoke-UserPart 'screen' 1
            $out = [ordered]@{ ok = $true; file = $r.file; width = $r.width; height = $r.height }
            if ($Inline) { $out.png_base64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($r.file)) }
            Out-Json $out
        }
        catch { Out-Json ([ordered]@{ ok = $false; reason = $_.Exception.Message }) }
    }
    'status' {
        $state = Get-State
        $lines = @()
        if (Test-Path $ProgressFile) { $lines = @([IO.File]::ReadAllLines($ProgressFile, $Utf8)) }
        $new = @()
        if ($Offset -lt $lines.Count) { $new = @($lines[$Offset..($lines.Count - 1)]) }
        $task = Get-Task
        $up = ((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalMinutes
        if ($state -eq 'running' -and $task -and $task.State -ne 'Running' -and -not (Test-Path $ResultFile) -and $up -gt 5) {
            # (right after a boot the startup task may not have started yet)
            $state = 'failed'; $new += 'The test task stopped without a result.'
        }
        elseif ($state -eq 'rebooting' -and (Test-Path $CheckpointFile)) {
            $cp = Read-Json $CheckpointFile
            if ((Get-BootTime) -ne [string]$cp.boot -and $up -gt 10 -and $task -and $task.State -ne 'Running') {
                $state = 'failed'; $new += 'The test did not continue after the restart.'
            }
        }
        Out-Json ([ordered]@{ state = $state; progress = $new; next = $lines.Count })
    }
    'abort' {
        Stop-UserParts
        if (Get-Task) { Stop-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue }
        if (Test-Path $PidFile) { Stop-Tree ([int](Get-Content $PidFile -Raw)) }
        Step 'Test aborted'
        Set-State 'aborted'
        Out-Json ([ordered]@{ aborted = $true })
    }
    'cleanup' {
        Stop-UserParts
        foreach ($t in @(Get-ScheduledTask -TaskPath $TaskPath -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like "*-$RunId*" })) {
            Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $t.TaskName -Confirm:$false -ErrorAction SilentlyContinue
        }
        if (Test-Path $ContentDir) { Remove-Item $ContentDir -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item $RunDir -Recurse -Force -ErrorAction SilentlyContinue
        Out-Json ([ordered]@{ cleaned = $true })
    }
}
