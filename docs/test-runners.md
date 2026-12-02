# Test runners

A test runner installs a finished package on a real Windows and reports what happened. It emulates the
Intune Management Extension: the install command runs as **SYSTEM in session 0**, started from **32-bit
cmd.exe in the unpacked package folder** (so `powershell.exe` is the 32-bit one and `System32` / `HKLM\SOFTWARE`
are redirected, like on a real device), with the timeout from the package. Then the runner checks the
detection rules on the machine itself, runs the uninstall command and checks the detection again.

The result page shows a report with every step, exit codes, which processes were still running on a timeout,
new entries in Programs and Features, new services and the collected logs. The report, the raw result and the
logs are also added to the download zip under `tests/`.

Runners are plugins. Built in today:

| Type | Status | What it is |
|---|---|---|
| Windows machine | available | A Windows PC or VM you provide, reached over SSH |
| Linux VM host | planned (phase 2) | A Debian host with QEMU/KVM that starts a fresh Windows VM for every test |

## Settings page

Open **Settings** in the top bar. Runners hold credentials for other machines, so set `ADMIN_KEY`: the settings
page then asks for it (the session lasts 8 hours). Without `ADMIN_KEY`, the normal access key is enough.

Runner secrets (generated SSH keys, passwords, tokens) are stored encrypted in `DATA_DIR/packager.db`. Set
`SECRET_KEY` to a long random value; without it, a key file `DATA_DIR/secret.key` is created. Lose both and the
runners have to be set up again.

## Windows machine

### What the machine needs

- Windows 10 22H2 or Windows 11, x64. A **VM** is strongly recommended, so it can be reset to a clean snapshot.
- **OpenSSH Server** (built into Windows), TCP 22 reachable from the packager.
- A **local admin account** that logs in with the runner's SSH key.
- Internet access (some installers download components).
- Not enrolled in Intune, no real data on it: the installers run as SYSTEM.
- RDP is **not** needed. Use it only if you want to watch the machine.

### Setting it up

1. Settings → **Add runner** → *Windows machine*. Enter a name, the host and (optional) the address of the
   packager for the firewall rule. Save.
2. The packager generates an SSH key pair for this runner and shows the public key. Click **Show setup
   script**, read it and run it once in an elevated Windows PowerShell on the test machine. It:
   - installs and starts the OpenSSH server,
   - creates the local admin `ipr-runner` with a random password that is never shown (login is by key only),
   - adds the runner's public key to `C:\ProgramData\ssh\administrators_authorized_keys` with the right ACL,
   - creates `C:\ProgramData\IntunePackagerRunner`,
   - allows TCP 22 from the packager's address only.
3. If the machine is a VM: shut it down cleanly or take the snapshot now (this is the clean state).
4. **Test connection**. On first contact the machine's SSH host key is saved; later connections must present
   the same key. After reinstalling the machine use *Forget* next to the trusted host keys.

### Reset before each test

Without a reset, every test leaves something behind and later tests become less reliable. With a VM, let the
runner roll back to a clean snapshot before each test:

- **Call a URL**, e.g. the Proxmox API:
  - URL: `https://pve:8006/api2/json/nodes/<node>/qemu/<vmid>/snapshot/<snapshot>/rollback`
  - Method: `POST`, body `{"start": 1}` (starts the VM after the rollback)
  - Auth header: `Authorization: PVEAPIToken=<user>@<realm>!<tokenid>=<secret>` (a token with `VM.Snapshot.Rollback` and `VM.PowerMgmt` on that VM)
  - Turn off TLS verification only for a self-signed certificate in your own network.
- **Run a command on the hypervisor over SSH** (the same runner key must be in that user's `authorized_keys`):
  - Proxmox: `qm rollback 120 clean && qm start 120`
  - Hyper-V (OpenSSH on the host): `powershell -c "Restore-VMCheckpoint -VMName pkg-test -Name clean -Confirm:$false; Start-VM pkg-test"`
  - libvirt: `virsh snapshot-revert pkg-test clean --running`

After the reset the runner waits (*Wait after reset*, default 45 s) and then retries SSH for up to 10 minutes.

### What happens during a test

1. Optional reset, then SSH to the machine.
2. Upload of the test harness (`Invoke-PackageTest.ps1`), the test spec and the package content to
   `C:\ProgramData\IntunePackagerRunner\<run>`.
3. The harness registers a scheduled task that runs as SYSTEM and starts it. The packager polls the progress
   every few seconds and shows it live.
4. The task unpacks the content to `C:\Windows\IMECache\IPR-<run>`, checks detection (should be false), runs
   the install, checks detection (must be true), runs the uninstall, checks detection (must be false), compares
   Programs and Features and services, and collects new `*.log` / `*.txt` files from `C:\Windows\Temp`,
   `C:\Windows\SystemTemp` and the package folder.
5. The packager downloads the result and the logs, then removes the task, the unpacked content and the run folder.

### Limits (phase 1)

- Only install behavior **System**. Apps with install behavior *User* cannot be tested yet.
- No reboot: if the install asks for one (3010/1641), detection is checked without rebooting.
- No live view of the screen. An installer that shows a dialog in session 0 hangs until the timeout; the report
  then lists the processes that were still running.
- One test at a time per Windows machine.

## Writing a runner plugin

A runner type is a subclass of `app.runners.RunnerPlugin`: it declares its form fields (the settings page builds
the form from them), its requirements, `check()` and `run_test()`. Register it in `app/runners/__init__.py`, or
ship it as a separate Python package with an entry point in the group `intune_packager.runners`. Reuse the
harness (`app/runners/harness/Invoke-PackageTest.ps1`) inside Windows, so every runner reports the same result.
