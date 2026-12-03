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
| Proxmox VE | available, not yet tried on a real cluster | Clones a Windows template on your Proxmox VE for every test, over the API |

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

- An installer that shows a dialog in session 0 hangs until the timeout; the report then lists the processes that
  were still running. The [live view](#live-view) shows the user's desktop, not session 0.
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

## Proxmox VE

Every test runs in a **fresh clone of a Windows template VM** on your Proxmox VE. The packager only talks to the
Proxmox API with an API token; nothing is installed on the nodes. Like on the Linux VM host, several tests can run
in parallel and users can pick the template per test.

> This runner was developed against a simulated Proxmox API. It has not run on a real cluster yet; please report
> what does not work.

### What it needs

- Proxmox VE 8 or 9, its API (port 8006) reachable from the packager.
- One or more Windows template VMs with the QEMU guest agent installed and the guest agent option on. For
  user-context tests the template needs a standard user that logs on automatically. The Packer images do both
  (next section).
- An ISO storage on the node (default `local`) for the package CD of each test.
- Ideally a bridge or VLAN for the test VMs with internet access and no access to your LAN.

### How it works

```
packager ──HTTPS, API token──► Proxmox VE API
                                ├─ ISO with harness, spec and package (on the ISO storage)
                                ├─ clone of the template (linked), in the pool intune-packager
                                └─ Windows VM ◄── QEMU guest agent (SYSTEM)
                                     └─ Invoke-PackageTest.ps1, the same harness as everywhere
```

- The packager builds a small ISO with the harness, the test spec and the package, uploads it, clones the template
  (a linked clone unless *Full clones* is on) into the pool, attaches the ISO as a CD, tags the clone
  `intune-packager` and starts it. With *Network bridge* set, the clone's first network card is moved to that
  bridge.
- When the guest agent answers, the packager copies the harness from the CD and starts the test through the guest
  agent, then polls the progress. User context and restarts work as on a Windows machine; while Windows restarts,
  the guest agent is away and the runner waits.
- At the end it takes a screenshot of the user's desktop, reads the result and the logs through the guest agent,
  stops the clone, deletes it with its disks and deletes the ISO. With *Keep the VMs of failed tests*, a failed
  test leaves the stopped clone in the pool (CD removed) for troubleshooting; delete it yourself.
- **Test connection** warns about leftover `ipr-…` VMs in the pool.

### Security

- The setup script creates the user `ipr-packager@pve` with the token `packager` and two roles. On the pool, the
  ISO storage and the storages of the templates: create, configure (CD, disk, network, options), start, stop and
  delete VMs, use the guest agent, upload and delete ISOs. On each template only `VM.Audit` and `VM.Clone`: the
  token can read and clone them, not change or delete them. VMs outside the pool are out of reach.
- The token has privilege separation off, so it has exactly the user's rights above, nothing more.
- The guest agent runs commands as SYSTEM inside the clones only. The packager never needs a password of the VMs.
- The API certificate is pinned on the first **Test connection** (TLS setting *Pin*), like the SSH host keys of the
  other runners. If Proxmox gets a new certificate, click *Forget* next to *Trusted keys* in the runner's settings and test again. With
  a certificate from a trusted CA, choose *Verify against trusted CAs*.
- The packager does not isolate the network itself (unlike the VM host's `ipr-isolated`). Put the test VMs on a
  separate bridge or VLAN, or use the Proxmox firewall (the clones are tagged `intune-packager`).

### Templates

Build the image with the Packer template, but keep the disk instead of importing it into `ip-vmhost` (any Linux
with KVM works, a Proxmox node too: `apt install packer xorriso` after adding HashiCorp's apt repository):

```bash
git clone https://github.com/eliasthecactus/intune-packager.git && cd intune-packager/vmhost/packer
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso --output /srv/images                     # -> win11-bare.qcow2
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso --output /srv/images --variant runtimes  # -> win11-runtimes.qcow2
```

Then on the node, create a template from it (UEFI, SATA disk, VirtIO network, as built):

```bash
qm create 9000 --name win11-bare --ostype win11 --machine q35 --bios ovmf --cpu host --cores 2 --memory 4096 \
  --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0 --sata0 local-lvm:0,import-from=/srv/images/win11-bare.qcow2 \
  --boot order=sata0 --net0 virtio,bridge=vmbr9 --agent enabled=1
qm template 9000
```

Any other Windows VM works too: install the QEMU guest agent and the VirtIO drivers, turn the guest agent option
on, add a standard user with autologon for user-context tests and turn Windows Update off, then convert it to a
template. For full clones it does not have to be a template.

### Setting it up

1. Create the templates (above).
2. Settings → **Add runner** → *Proxmox VE*. Enter the API URL, the node with the templates and one line per
   template (`win11-bare = 9000  Windows 11, nothing extra`). Keep the token ID. Save.
3. **Show setup script**, read it and run it once as root on that node: `bash setup-<name>.sh`. It prints the token
   secret once; paste it into the runner (**Edit** → *API token secret*). Run the script again after adding
   templates or changing the pool, storages or bridge (an existing token is kept).
4. **Test connection**. It pins the certificate, lists the templates and reports templates without the guest agent
   option, a missing ISO storage and leftover test VMs.

### Limits

- One node: the clones run on the node that holds the templates.
- The final screenshot and the live view show the desktop of the logged-on user (taken by the harness), not the
  console, so a VM that does not boot to the desktop has no picture. Look at the console in Proxmox instead (keep
  the VM with *Keep the VMs of failed tests*).
- x64 Windows only.

## Live view

While a test runs, its card on the result page has **Show the screen**; tests the AI runs while packaging show it
on the *Working on it* page. While it is open, the runner takes a picture about every 10 seconds. Nothing is taken
when nobody watches, and only the latest picture is kept, in memory. The screenshots in `logs.zip` are separate.

| Runner | What you see |
|---|---|
| Windows machine | The desktop of the logged-on user (the harness takes it through a task as that user) |
| Linux VM host | The VM console (QEMU screendump), from the moment the VM is started: boot, logon screen, desktop |
| Proxmox VE | The desktop of the logged-on user, through the guest agent |

Installers running as SYSTEM draw on a hidden desktop, so their dialogs are not in the picture; user-context
installs are. The VM host needs helper version 3 for the live view: run the setup script again after updating
the packager (the check warns when the versions differ).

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
For the live view, accept the optional `live` argument of `run_test()`: when `live.wanted()` is true, call
`live.tried()`, take a PNG and pass it to `live.put()`. The harness action `screenshot` (with `-Inline` for base64
output) takes one of the user's desktop.
