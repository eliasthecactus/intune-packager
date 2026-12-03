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
| Linux VM host | available | A Debian/Ubuntu host with QEMU/KVM that starts a fresh Windows VM for every test |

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

### User context

For apps with install behavior *User*, the install, the detection checks and the app start run as the user who is
logged on to the console, with a standard (not elevated) token in the user's session, like the IME does it.
The harness starts each of these parts through a scheduled task for that user (no password needed) and keeps
the SYSTEM task for everything else (snapshots, event log, logs). `HKEY_CURRENT_USER` rules and paths such as
`%LOCALAPPDATA%` are checked as that user, per-user entries in Programs and Features are compared too, and the
user's `%TEMP%` goes into the logs.

A user must be logged on during the test, so set up **autologon of a standard user** on the test machine. The
runner check warns when nobody is logged on; a test without a user fails with a clear message.

### Restarts

The harness restarts Windows when Intune would: exit code *softReboot*/*hardReboot* (3010/1641 by default) with
the restart behavior *Determine behavior based on return codes* or *App install may force a device restart*,
or a successful install with *Intune will force a mandatory device restart*. *No specific action* never restarts.
After the boot a startup trigger continues the test: it checks detection again and goes on with the uninstall
(which can restart as well). At most 3 restarts per test.

- Detected only after the restart: passed, with a note (Intune checks detection right after the install).
- An installer that restarts Windows by itself is noticed and reported as a problem, unless the restart behavior
  is *App install may force a device restart*.
- The packager waits up to 15 minutes for SSH after a restart.

### Limits

- No live view of the screen. An installer that shows a dialog in session 0 hangs until the timeout; the report
  then lists the processes that were still running.
- One test at a time per Windows machine.

## Linux VM host

Every test runs in a **fresh Windows VM**: the host creates a copy-on-write overlay of a golden image, boots it,
runs the test and deletes the overlay. No reset is needed, several tests can run in parallel, and users can pick
the image per test (for example `win11-bare` and `win11-runtimes`: a package that only passes on the second one
is missing a runtime).

### What the host needs

- Debian 12/13 or Ubuntu 22.04+, x86_64, with VT-x/AMD-V. If the host is itself a VM, nested virtualisation
  must be on (Proxmox: CPU type `host`).
- About 4 GB RAM and 2 vCPUs per parallel test plus 1 GB for the host, an SSD with 70 GB+ per image.
- SSH reachable from the packager. Nothing else is opened.
- Internet access for the VMs (some installers download components).

### How it works

```
packager ──SSH (key may only run ip-vmhost)──► VM host
                                               ├─ ip-vmhost: overlay of the image, package CD, QEMU
                                               └─ Windows VM ◄── QEMU guest agent (SYSTEM)
                                                    └─ Invoke-PackageTest.ps1, the same harness as on a Windows machine
```

- The packager uploads the harness, the test spec and the package and starts the test. `ip-vmhost` runs the test
  in the background, so a dropped SSH connection does not stop it. The packager polls the progress.
- The package reaches the VM as a read-only CD. Commands run through the QEMU guest agent, which runs as
  LocalSystem, and the harness then emulates the Intune Management Extension exactly as on a Windows machine.
- At the end the host takes a screenshot of the VM screen (also when Windows does not boot), downloads the result
  and the logs, stops the VM and deletes the overlay. The packager then removes the run on the host.
- QEMU runs as the unprivileged user `ipr-vmhost`, not through libvirt. libvirt is only used for the VM network.

### Security

- The runner's key is in `authorized_keys` with `restrict,command="/usr/local/bin/ip-vmhost ssh"`: no shell, no
  port forwarding, no SFTP. `ip-vmhost` only accepts its own commands, checks every argument (run ids, file names,
  sizes) and only works inside `/var/lib/ip-vmhost`.
- The VMs are in their own network `ipr-isolated` (NAT). nftables drops their traffic to private, link-local and
  multicast addresses and to the host itself, except DHCP and DNS. VMs have no open ports to the outside.
- The golden images are read-only; every run writes only to its own overlay, which is deleted afterwards.
- `qemu-bridge-helper` is made setuid root (this is how unprivileged QEMU joins a bridge). It only allows the
  bridges listed in `/etc/qemu/bridge.conf`, which is just `virbr-ipr`.
- If you use `nftables.service` with `flush ruleset`, restart `ip-vmhost-firewall.service` after reloading it.

### Setting it up

1. Settings → **Add runner** → *Linux VM host*. Enter the host; keep *VM network* unless `10.251.0.0/24` exists in
   your LAN. Save.
2. **Show setup script**, read it and run it once as root on the host: `sudo bash setup-<name>.sh`. It installs
   QEMU/KVM, OVMF, swtpm, xorriso and libvirt, creates the user `ipr-vmhost`, installs `/usr/local/bin/ip-vmhost`,
   adds the runner's key (restricted, see above) and creates the isolated network. Run it again after updating
   the packager (the check warns when the helper versions differ) or after changing *Parallel tests*.
3. Build an image (next section). `sudo -u ipr-vmhost ip-vmhost doctor` shows what is still missing.
4. **Test connection**. The host key is pinned on first contact, like for Windows machines.

### Building images

[vmhost/packer](../vmhost/packer) contains a Packer template that installs Windows unattended, adds the VirtIO
drivers and the QEMU guest agent, turns Windows Update off and imports the result:

```bash
# on the VM host, once: Packer from HashiCorp's apt repository, see vmhost/packer/README.md
git clone https://github.com/eliasthecactus/intune-packager.git && cd intune-packager/vmhost/packer
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso                     # -> win11-bare
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso --variant runtimes  # -> win11-runtimes
```

The `runtimes` variant adds the Visual C++ 2015-2022 redistributables (x86, x64), the .NET Desktop Runtimes 8 and
10 (x86, x64) and WebView2. Rebuild the images about once a month: Windows Update is off inside them, and
evaluation media expire after 90 days. The check warns when an image is older than 60 days.

You can also import any Windows disk that has the QEMU guest agent and the VirtIO serial driver installed:

```bash
sudo ip-vmhost image import win10-22h2 /path/win10.qcow2 --vars /path/OVMF_VARS.fd   # UEFI
sudo ip-vmhost image import win10-legacy /path/win10.vmdk --firmware bios --nic e1000e
sudo ip-vmhost image list
```

Options: `--memory` (MB, default 4096), `--cpus` (2), `--disk-bus sata|virtio` (sata), `--nic virtio|e1000e`,
`--tpm` (a fresh TPM 2.0 per run), `--secure-boot`, `--replace`, `--move`.

### Limits

- User context and restarts work as on a Windows machine. The Packer images log on the standard user `user`
  automatically; a restart is a normal guest reboot, QEMU keeps running and the helper waits for the guest agent.
- Screenshots show the console: at the end, on errors and every 5 minutes while a test runs. Installers running
  as SYSTEM draw on a hidden desktop, so the dialog of a hanging install is usually not visible there; user-context
  installs run on the console, so their dialogs are.
- x64 Windows only, no ARM64.

## AI tests while packaging

On the upload form, *Test while packaging* picks a runner (and an image, if the runner has several). The AI then
gets a `test_package` tool and must test the package before it may finish:

1. It writes the package and calls `test_package` with the commands, detection rules and return codes it will
   deliver. The test is the same one as *Run test* on the result page; the progress shows in the activity log.
2. The AI gets the result and short log excerpts back (install exit code, detection, uninstall, leftovers, the
   smoke test). When something fails, it fixes the package and tests again.
3. At most `AGENT_MAX_TESTS` runs per job (default 3). A test takes a few minutes, mostly the Windows boot.

**Smoke test**: when the AI names the app's main executable (`main_executable`), the harness starts it after the
install as SYSTEM for a few seconds (default 15, max. 120). It reports whether the process stayed up, its exit
code and loader errors: missing DLLs (`0xC0000135`), missing .NET (`0x80008096` etc.) and the *Application Popup*
events Windows logs for them. An app that exits by itself is only noted, not a failure.

**Dependencies**: with a bare and a runtimes image, the AI can test the same package on both. A failure on the
bare image and a pass on the runtimes image confirms a missing runtime; the AI lists it under *Dependencies* with
both tests as evidence instead of bundling it (unless *Bundle prerequisites* is on).

**Verification**: the README and the result page show the outcome of the last AI test, but only if it tested
exactly the delivered package (a fingerprint over the commands, detection rules, return codes and the files in the
package). If the AI changed anything after its last test, the README says the delivered version is not tested.
The reports of all AI tests are in the zip under `tests/`.

This includes packages with install behavior *User* (tested as the logged-on user) and packages that need a
restart.

## Writing a runner plugin

A runner type is a subclass of `app.runners.RunnerPlugin`: it declares its form fields (the settings page builds
the form from them), its requirements, `check()` and `run_test()`. Register it in `app/runners/__init__.py`, or
ship it as a separate Python package with an entry point in the group `intune_packager.runners`. Reuse the
harness (`app/runners/harness/Invoke-PackageTest.ps1`) inside Windows, so every runner reports the same result.
