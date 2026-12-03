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

    Fidelity to Intune: commands run as SYSTEM in session 0, started from 32-bit cmd.exe in the
    package folder, so "powershell.exe" is the 32-bit one and System32/HKLM\SOFTWARE are redirected,
    like under the 32-bit IME. %SystemRoot%\Sysnative works as on real devices.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet('start', 'run', 'status', 'abort', 'cleanup')][string]$Action,
    [Parameter(Mandatory = $true)][string]$RunDir,
    [int]$Offset = 0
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
    if ($hive -eq 'CurrentUser') { return @($false, 'HKEY_CURRENT_USER is not meaningful in SYSTEM context (user installs are not tested yet)') }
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
    $file = Join-Path $RunDir "detect-$Index.ps1"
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
function Get-ArpEntries {
    $list = @()
    foreach ($view in 'Registry64', 'Registry32') {
        $key = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view).OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
        if (-not $key) { continue }
        foreach ($name in $key.GetSubKeyNames()) {
            $k = $key.OpenSubKey($name)
            $display = $k.GetValue('DisplayName')
            if (-not $display) { continue }
            $list += , ([ordered]@{ id = "$view|$name"; name = [string]$display; version = [string]$k.GetValue('DisplayVersion');
                    publisher = [string]$k.GetValue('Publisher'); uninstall = [string]$k.GetValue('UninstallString') })
        }
    }
    return $list
}

function Get-Snapshot {
    return @{ arp = @(Get-ArpEntries); services = @(Get-Service | ForEach-Object { $_.Name }) }
}

function Compare-Snapshots($Before, $After) {
    $ids = @{}; foreach ($e in $Before.arp) { $ids[$e.id] = $true }
    $svc = @{}; foreach ($s in $Before.services) { $svc[$s] = $true }
    return [ordered]@{
        arp_added      = @($After.arp | Where-Object { -not $ids.ContainsKey($_.id) })
        services_added = @($After.services | Where-Object { -not $svc.ContainsKey($_) })
    }
}

function Save-Logs([datetime]$Since) {
    $dest = Join-Path $RunDir 'logs'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    $total = 0; $names = @()
    $sources = @((Join-Path $env:SystemRoot 'Temp'), (Join-Path $env:SystemRoot 'SystemTemp'), $ContentDir)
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

# ------------------------------------------------------------------ the test
function Invoke-Run {
    Set-State 'running'
    $started = Get-Date
    $spec = Get-Content (Join-Path $RunDir 'spec.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $os = Get-CimInstance Win32_OperatingSystem
    $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $result = [ordered]@{
        harness_version = 2; started = $started.ToString('o'); computer = $env:COMPUTERNAME
        os = "$($os.Caption) $($cv.DisplayVersion) (build $($cv.CurrentBuild).$($cv.UBR))"
        issues = @(); notes = @()
    }
    $minutes = 60
    if ($spec.max_install_minutes) { $minutes = [int]$spec.max_install_minutes }

    Step 'Unpacking the package content'
    if (Test-Path $ContentDir) { Remove-Item $ContentDir -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $ContentDir | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory((Join-Path $RunDir 'package.zip'), $ContentDir)

    $before = Get-Snapshot
    Step 'Checking detection before the install'
    $result.detection_before = Test-Detection $spec.detection_rules
    if ($result.detection_before.detected) {
        $result.issues += 'The app was already detected before the install: the machine is not clean, results are not reliable.'
    }

    Step "Installing as SYSTEM (timeout $minutes min): $($spec.install_command)"
    $install = Invoke-TestCommand ([string]$spec.install_command) $minutes
    $install.interpreted = Get-CodeType $install.exit_code $spec.return_codes
    $result.install = $install
    if ($install.timed_out) {
        $result.issues += "The install did not finish within $minutes minutes. It probably waits for input (not silent) or a dialog in session 0."
    }
    elseif (-not (Test-Ok $install.interpreted)) {
        $result.issues += "The install ended with exit code $($install.exit_code) ($($install.interpreted))."
    }
    if (@('softReboot', 'hardReboot') -contains $install.interpreted) {
        $result.notes += 'The install requested a reboot. Detection was checked without rebooting.'
    }
    Step "Install finished: exit $($install.exit_code) ($($install.interpreted)) after $($install.duration_s) s"

    Step 'Checking detection after the install'
    $result.detection_after_install = Test-Detection $spec.detection_rules
    if (-not $result.detection_after_install.detected) {
        $result.issues += 'The detection rules do not detect the app after the install. Intune would report the install as failed.'
    }
    if ($spec.smoke_test -and $spec.smoke_test.path -and $result.detection_after_install.detected) {
        Step "Starting the app as SYSTEM for a few seconds: $($spec.smoke_test.path)"
        $smoke = Invoke-SmokeTest $spec.smoke_test
        $result.smoke_test = $smoke
        if (-not $smoke.ok) {
            $why = @($smoke.problem) + @($smoke.loader_events) | Where-Object { $_ }
            $result.issues += 'The app does not start properly: ' + ($why -join ' | ')
        }
        elseif (-not $smoke.still_running) {
            $result.notes += "The app exited by itself after $($smoke.ran_s) s with exit code $($smoke.exit_code) (no loader error)."
        }
        Step $(if ($smoke.ok) { "App start: OK ($(if ($smoke.still_running) { 'still running' } else { "exit $($smoke.exit_code)" }) after $($smoke.ran_s) s)" } else { "App start failed: $($smoke.problem)" })
    }
    $mid = Get-Snapshot
    $result.changes_after_install = Compare-Snapshots $before $mid

    if ($spec.uninstall_command) {
        Step "Uninstalling as SYSTEM: $($spec.uninstall_command)"
        $uninstall = Invoke-TestCommand ([string]$spec.uninstall_command) $minutes
        $uninstall.interpreted = Get-CodeType $uninstall.exit_code $spec.return_codes
        $result.uninstall = $uninstall
        if ($uninstall.timed_out) { $result.issues += "The uninstall did not finish within $minutes minutes." }
        elseif (-not (Test-Ok $uninstall.interpreted)) { $result.issues += "The uninstall ended with exit code $($uninstall.exit_code) ($($uninstall.interpreted))." }
        Step "Uninstall finished: exit $($uninstall.exit_code) ($($uninstall.interpreted)) after $($uninstall.duration_s) s"

        Step 'Checking detection after the uninstall'
        $result.detection_after_uninstall = Test-Detection $spec.detection_rules
        if ($result.detection_after_uninstall.detected) {
            $result.issues += 'The app is still detected after the uninstall. Intune would report the uninstall as failed.'
        }
        $after = Get-Snapshot
        $result.leftovers_after_uninstall = Compare-Snapshots $before $after
        if ($result.leftovers_after_uninstall.arp_added.Count -gt 0) {
            $result.notes += 'Programs list still has entries after the uninstall: ' + (($result.leftovers_after_uninstall.arp_added | ForEach-Object { $_.name }) -join ', ')
        }
    }
    else { $result.notes += 'No uninstall command, uninstall not tested.' }

    Step 'Collecting logs'
    $result.logs = @(Save-Logs $started)
    $result.passed = ($result.issues.Count -eq 0)
    $result.finished = (Get-Date).ToString('o')
    Write-Json $ResultFile $result
    Step $(if ($result.passed) { 'Test passed' } else { "Test found $($result.issues.Count) problem(s)" })
    Set-State 'done'
}

# ------------------------------------------------------------------ actions
switch ($Action) {
    'start' {
        foreach ($f in 'spec.json', 'package.zip') { if (-not (Test-Path (Join-Path $RunDir $f))) { throw "$f is missing in $RunDir" } }
        Remove-Item $ProgressFile, $StateFile, $ResultFile -ErrorAction SilentlyContinue
        Set-State 'starting'
        if (Get-Task) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false }
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arg = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action run -RunDir `"$RunDir`""
        $taskAction = New-ScheduledTaskAction -Execute $ps -Argument $arg -WorkingDirectory $RunDir
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 6) -AllowStartIfOnBatteries `
            -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $taskAction -Principal $principal -Settings $settings -Force | Out-Null
        Start-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName
        Out-Json ([ordered]@{ started = $true; task = "$TaskPath$TaskName" })
    }
    'run' {
        try { Invoke-Run }
        catch {
            $msg = "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
            Step "Test harness error: $msg"
            Write-Json $ResultFile ([ordered]@{ harness_version = 2; passed = $false; error = $msg; issues = @("Test harness error: $msg") })
            Set-State 'failed'
        }
    }
    'status' {
        $state = Get-State
        $lines = @()
        if (Test-Path $ProgressFile) { $lines = @([IO.File]::ReadAllLines($ProgressFile, $Utf8)) }
        $new = @()
        if ($Offset -lt $lines.Count) { $new = @($lines[$Offset..($lines.Count - 1)]) }
        if (@('running', 'starting') -contains $state) {
            $task = Get-Task
            if ($task -and $task.State -ne 'Running' -and $state -eq 'running' -and -not (Test-Path $ResultFile)) {
                $state = 'failed'; $new += 'The test task stopped without a result.'
            }
        }
        Out-Json ([ordered]@{ state = $state; progress = $new; next = $lines.Count })
    }
    'abort' {
        if (Get-Task) { Stop-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue }
        if (Test-Path $PidFile) { Stop-Tree ([int](Get-Content $PidFile -Raw)) }
        Step 'Test aborted'
        Set-State 'aborted'
        Out-Json ([ordered]@{ aborted = $true })
    }
    'cleanup' {
        if (Get-Task) { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false }
        if (Test-Path $ContentDir) { Remove-Item $ContentDir -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item $RunDir -Recurse -Force -ErrorAction SilentlyContinue
        Out-Json ([ordered]@{ cleaned = $true })
    }
}
