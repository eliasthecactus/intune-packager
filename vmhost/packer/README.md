# Windows test images (Packer)

Builds the golden images for the *Linux VM host* test runner and imports them into `ip-vmhost`. Run it on the VM
host after the runner's setup script. With `--output DIR` it only builds the qcow2 disk, for example for a
*Proxmox VE* template (any Linux with KVM, Packer, QEMU, OVMF and xorriso works, a Proxmox node too).

| File | Purpose |
|---|---|
| `build.sh` | Downloads the VirtIO drivers, runs Packer, imports the image (`ip-vmhost image import`) |
| `windows.pkr.hcl` | Packer template: QEMU/KVM, q35, UEFI, AHCI disk, unattended install, no WinRM/SSH |
| `autounattend.xml.pkrtpl` | Unattended setup: skips the TPM/Secure Boot check, local admin `tester` with autologon |
| `setup.ps1` | Runs at the first logon: VirtIO drivers, QEMU guest agent, no Windows Update, no device encryption, standard user with autologon, optional runtimes, shutdown |

## Install Packer (Debian/Ubuntu)

```bash
sudo apt-get install -y gpg curl lsb-release
curl -fsSL https://apt.releases.hashicorp.com/gpg | sudo gpg --dearmor -o /usr/share/keyrings/hashicorp.gpg
echo "deb [signed-by=/usr/share/keyrings/hashicorp.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" \
  | sudo tee /etc/apt/sources.list.d/hashicorp.list
sudo apt-get update && sudo apt-get install -y packer
```

## Build

Get a Windows 11 x64 ISO, for example the evaluation of Windows 11 Enterprise from the Microsoft Evaluation
Center (90 days), or your company's media.

```bash
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso                     # -> win11-bare
sudo ./build.sh --iso /srv/iso/Win11_Enterprise_Eval_x64.iso --variant runtimes  # -> win11-runtimes
sudo ./build.sh --iso /srv/iso/Win11_x64.iso --edition "Windows 11 Pro" --key <generic key> --name win11-pro
```

| Option | Default | |
|---|---|---|
| `--variant` | `bare` | `runtimes` adds VC++ 2015-2022 x86/x64, .NET Desktop 8 and 10 x86/x64, WebView2 |
| `--name` | `win11-<variant>` | Image name in `ip-vmhost` and in the packager |
| `--edition` | `Windows 11 Enterprise Evaluation` | Edition in `install.wim` (`/IMAGE/NAME`) |
| `--key` | none | Product key, if the media need one |
| `--sha256` | none | Checksum of the ISO |
| `--locale`, `--timezone` | `en-US`, `UTC` | e.g. `de-CH`, `W. Europe Standard Time` |
| `--output` | none | Keep `DIR/<name>.qcow2` instead of importing it into `ip-vmhost`, e.g. for a Proxmox template (see [docs/test-runners.md](../../docs/test-runners.md#templates)). Works without the VM host setup |

A build takes 30 to 90 minutes and needs about 70 GB in `/var/lib/ip-vmhost/build` (`WORK=` changes that).
Packer shows a VNC port on `127.0.0.1`; to watch, tunnel it: `ssh -L 5900:127.0.0.1:59xx host`.

If `setup.ps1` fails, the VM stays on and the build ends after the 3 h shutdown timeout. The log is in
`C:\Windows\Temp\ipr-image-setup.log` inside the VM (look via VNC).

## Notes

- **No Windows Update** inside the images, so every test starts from the same state. Rebuild monthly to get the
  current patches; the runner check warns after 60 days.
- **Licensing**: evaluation media are meant for testing and expire after 90 days. For longer use in a company,
  use media and licences you are entitled to (e.g. Enterprise/VDA).
- The test VMs have no TPM and no Secure Boot (the hardware check is skipped during setup). Use
  `ip-vmhost image import ... --tpm --secure-boot` with your own image if you need them.
- Two local accounts: `tester` (administrator, its random password is printed at the end of the build) and `user`
  (standard user with a random password, logs on automatically). Tests of apps with install behavior *User*
  install as `user`, like on a managed device where users are not administrators. The VMs have no open ports, so
  the passwords are only needed when you boot an image by hand.
