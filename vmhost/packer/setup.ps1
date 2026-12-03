<#
    Runs once at the first logon of the Windows test image (autounattend.xml, FirstLogonCommands).
    Installs the VirtIO drivers and the QEMU guest agent, makes the image quiet and reproducible, optionally
    installs common runtimes, then shuts the VM down (Packer waits for that). On an error the VM stays on and
    the build fails with a timeout; the log is C:\Windows\Temp\ipr-image-setup.log (watch via VNC).
#>
param(
    [ValidateSet('bare', 'runtimes')][string]$Variant = 'bare',
    [string]$TesterPassword = ''  # kept for the template; tester's password is set by autounattend.xml
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
Start-Transcript -Path 'C:\Windows\Temp\ipr-image-setup.log' -Append | Out-Null

function Install-Msi([string]$Path) {
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$Path`" /qn /norestart" -Wait -PassThru
    if ($p.ExitCode -notin 0, 3010) { throw "$Path failed with exit code $($p.ExitCode)" }
}

function Install-Download([string]$Name, [string]$Url, [string]$Arguments) {
    $file = Join-Path $env:TEMP ([IO.Path]::GetRandomFileName() + '.exe')
    for ($i = 1; $i -le 5; $i++) {
        try { Invoke-WebRequest -Uri $Url -OutFile $file -UseBasicParsing; break }
        catch { if ($i -eq 5) { throw "download of $Name failed: $_" }; Start-Sleep -Seconds (10 * $i) }
    }
    $p = Start-Process $file -ArgumentList $Arguments -Wait -PassThru
    # 1638: a newer version is already installed
    if ($p.ExitCode -notin 0, 3010, 1638) { throw "$Name failed with exit code $($p.ExitCode)" }
    Remove-Item $file -Force
    Write-Output "Installed $Name"
}

try {
    # 1. VirtIO drivers (network, serial port for the guest agent) and the QEMU guest agent
    Install-Msi (Join-Path $src 'virtio-win-gt-x64.msi')
    Install-Msi (Join-Path $src 'qemu-ga-x86_64.msi')
    Set-Service -Name 'QEMU-GA' -StartupType Automatic
    Start-Service -Name 'QEMU-GA'

    # 2. Never sleep, no hibernation file
    powercfg.exe /hibernate off
    powercfg.exe /change standby-timeout-ac 0
    powercfg.exe /change monitor-timeout-ac 0

    # 3. No Windows Update: every test starts from the same state. Rebuild the image monthly instead.
    $au = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    New-Item -Path $au -Force | Out-Null
    Set-ItemProperty -Path $au -Name NoAutoUpdate -Value 1 -Type DWord
    Stop-Service -Name wuauserv -Force -ErrorAction SilentlyContinue
    Set-Service -Name wuauserv -StartupType Disabled
    foreach ($svc in 'UsoSvc', 'WaaSMedicSvc') {
        try { Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" -Name Start -Value 4 -Type DWord }
        catch { Write-Output "could not disable ${svc}: $_" }
    }
    $store = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore'
    New-Item -Path $store -Force | Out-Null
    Set-ItemProperty -Path $store -Name AutoDownload -Value 2 -Type DWord

    # 4. No BitLocker device encryption (the test VMs get no persistent TPM)
    New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker' -Force | Out-Null
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\BitLocker' -Name PreventDeviceEncryption -Value 1 -Type DWord

    # 5. A standard user "user" with permanent autologon: user-context tests install as this user, like on a
    #    managed device where users are not administrators. "tester" stays the admin account for manual work.
    $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
    $userPassword = -join (1..20 | ForEach-Object { $chars | Get-Random })
    $secure = ConvertTo-SecureString $userPassword -AsPlainText -Force
    New-LocalUser -Name 'user' -Password $secure -FullName 'Test user' -PasswordNeverExpires -AccountNeverExpires | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member 'user'
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $wl -Name AutoAdminLogon -Value '1'
    Set-ItemProperty -Path $wl -Name DefaultUserName -Value 'user'
    Set-ItemProperty -Path $wl -Name DefaultDomainName -Value $env:COMPUTERNAME
    Set-ItemProperty -Path $wl -Name DefaultPassword -Value $userPassword
    Remove-ItemProperty -Path $wl -Name AutoLogonCount -ErrorAction SilentlyContinue
    # first logon of a new user shows the "Hi" animation; skip it so the desktop is ready sooner
    Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableFirstLogonAnimation -Value 0 -Type DWord

    # 6. Variant "runtimes": what many apps expect. A test that only passes here names a missing dependency.
    if ($Variant -eq 'runtimes') {
        for ($i = 0; $i -lt 60 -and -not (Test-Connection -ComputerName 'aka.ms' -Count 1 -Quiet); $i++) { Start-Sleep 5 }
        $runtimes = @(
            @('VC++ 2015-2022 x64', 'https://aka.ms/vs/17/release/vc_redist.x64.exe', '/install /quiet /norestart'),
            @('VC++ 2015-2022 x86', 'https://aka.ms/vs/17/release/vc_redist.x86.exe', '/install /quiet /norestart'),
            @('.NET Desktop Runtime 8 x64', 'https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe', '/install /quiet /norestart'),
            @('.NET Desktop Runtime 8 x86', 'https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x86.exe', '/install /quiet /norestart'),
            @('.NET Desktop Runtime 10 x64', 'https://aka.ms/dotnet/10.0/windowsdesktop-runtime-win-x64.exe', '/install /quiet /norestart'),
            @('.NET Desktop Runtime 10 x86', 'https://aka.ms/dotnet/10.0/windowsdesktop-runtime-win-x86.exe', '/install /quiet /norestart'),
            @('WebView2 Runtime', 'https://go.microsoft.com/fwlink/p/?LinkId=2124703', '/silent /install')
        )
        foreach ($r in $runtimes) { Install-Download $r[0] $r[1] $r[2] }
    }

    # 7. Remove traces of the unattended setup (it contains the password)
    Remove-Item -Path 'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\*' -Force -ErrorAction SilentlyContinue
    Write-Output "Image setup ($Variant) finished"
    Stop-Transcript | Out-Null
    & shutdown.exe /s /t 10 /f /d p:4:1
}
catch {
    Write-Output "IMAGE SETUP FAILED: $_"
    Stop-Transcript | Out-Null
    throw
}
