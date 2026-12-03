# Concept: VM test worker

> Status: **phases 1 to 3 implemented** and the first part of phase 4: plugin-based test runners (*Windows
> machine*, *Linux VM host*), the agent loop where the AI tests its own package while packaging, user-context
> installs and restarts (see [test-runners.md](test-runners.md)). The rest of phase 4 is open.
>
> Change against the first version of this concept: the packager **connects to runners over SSH** instead of
> workers pulling jobs. Runners are added on the settings page (host, user, generated key, test), which needs no
> extra service on the target. A pull-based agent stays an option for hosts behind NAT.
>
> Changes in phase 2: the VM host runs QEMU directly as an unprivileged user (`ip-vmhost`, forced SSH command)
> instead of a libvirt-python worker; libvirt only provides the isolated NAT network. The test inside the VM uses
> the same PowerShell harness as the Windows machine runner, started through the guest agent. The sections below
> are the original concept; where they differ, [test-runners.md](test-runners.md) describes what is built.
>
> Changes in phase 3: the tool is called `test_package`, the number of test runs per job is configurable
> (`AGENT_MAX_TESTS`, default 3), and the user picks the runner and image per job on the upload form.

The packager builds Intune Win32 apps without ever executing the installer. Everything it knows comes from
static analysis and web research, so every result carries the note "test on a pilot device". The VM test
worker closes that gap: it installs the generated package in a disposable Windows VM the same way Intune
would, checks detection, uninstalls it again and reports back what really happened.

## Goals

- **Prove the package works**: install exit code, detection after install, uninstall exit code, detection
  after uninstall, reboot requests, duration.
- **Catch non-silent installers**: a setup that waits for input hangs in session 0, exactly like under Intune.
  The worker sees the timeout and which process is still waiting.
- **Find real dependencies**: run the same package on a bare image and on an image with common runtimes.
  If it only works on the second one, the difference names the missing prerequisite. This complements the
  static dependency detection (PE imports, .NET target frameworks, MSI launch conditions).
- **Feed results back to the agent** so it can fix commands, detection rules or dependencies by itself.

## Non-goals

- Not a malware sandbox. Installers come from vendors or from the user; the isolation below is there to limit
  damage, not to analyse hostile code.
- Not a replacement for a pilot ring. Hardware, drivers, existing software and real policies are out of scope.
- No ARM64 tests on x86 hosts (emulated ARM64 Windows is far too slow to be useful).

## Architecture

```
┌──────────────────────┐   HTTPS, pull   ┌──────────────────────────────────────────┐
│ intune-packager      │ ◄────────────── │ intune-package-worker (Debian, KVM)      │
│  - jobs, agent, UI   │  claim / upload │  - polls for test jobs                    │
│  - test queue        │ ──────────────► │  - libvirt / QEMU, qcow2 overlays         │
│  - results + report  │   results       │  - qemu-guest-agent for commands (SYSTEM) │
└──────────────────────┘                 │  - isolated libvirt network               │
                                         └──────────────────────────────────────────┘
```

- The **worker pulls** jobs. The worker host needs no open port and can sit in a lab network or at home.
- Workers register with a token and announce their capabilities (images, architectures, parallel slots).
- Several workers can serve one packager; one worker can run several VMs in parallel.

### Worker API (sketch)

| Endpoint | Purpose |
|---|---|
| `POST /api/worker/claim` | Get the next test job matching the worker's images. Returns job id, package download URL, commands, detection rules, timeouts. |
| `GET /api/worker/jobs/{id}/package` | Download the package content (the decrypted folder, or the `.intunewin` plus keys). |
| `POST /api/worker/jobs/{id}/progress` | Stream progress events into the existing job log. |
| `POST /api/worker/jobs/{id}/result` | Upload the structured result, logs and screenshots. |

Auth: a per-worker token (`WORKER_TOKENS` on the packager), separate from the shared UI key.

## Worker host: QEMU/KVM on Debian

QEMU/KVM fits the project best: the packager already runs on Linux/Docker, and the worker is one more Python
service (`libvirt-python`) on a Debian machine. Hyper-V (checkpoints plus PowerShell Direct) works the same way
conceptually and could be a second backend later.

| Need | How |
|---|---|
| Disposable VMs | One golden image per variant (`win11-bare.qcow2`). Each run gets an overlay: `qemu-img create -b win11-bare.qcow2 -F qcow2 run-<id>.qcow2`. Created in milliseconds, deleted after the run. |
| Run commands as SYSTEM | `qemu-guest-agent` (`guest-exec` / `guest-exec-status`). The agent runs as LocalSystem on Windows, so commands run in the same account as the Intune Management Extension. |
| Package into the VM | Build a small ISO from the package folder (`genisoimage`) and attach it as a CD-ROM. Much faster than file transfer through the guest agent. |
| Screenshots | QMP `screendump`, nothing needed inside the guest. |
| Windows 11 | OVMF (UEFI, Secure Boot) and `swtpm` (TPM 2.0), virtio drivers from the `virtio-win` ISO. |
| Network isolation | Own libvirt network with nftables rules: internet allowed, RFC 1918 / link-local / the host blocked. |

Faster starts (later): save a booted VM's memory state once and restore it per run instead of booting
(seconds instead of 30-60 s). This is fiddly with UEFI NVRAM, so it is an optimisation, not a requirement.

### Images

- Built reproducibly with **Packer** (QEMU builder) and an `autounattend.xml`, rebuilt monthly with current
  updates. Rebuilding also avoids running into the 90-day limit of evaluation media.
- Windows Update disabled inside the images so that runs are comparable.
- A local test user with autologon for user-context installs.
- Planned variants:
  - `win11-bare`: Windows 11 (current release) x64, nothing extra
  - `win11-runtimes`: plus VC++ 2015-2022 x86/x64, .NET Desktop Runtime (current LTS), WebView2
  - `win10-22h2`: for customers still on Windows 10
- Licensing: evaluation media for the lab, or proper licences (e.g. Enterprise/VDA) when used in a company.

## Test run

1. Create an overlay from the requested image, attach the package ISO, start the VM.
2. Wait until the guest agent answers.
3. Copy the package to `C:\Windows\IMECache\<id>` (mirrors where Intune extracts content) and run the install
   command from there, **as SYSTEM, from 32-bit PowerShell**
   (`C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe`) so file-system and registry redirection
   behave like under the 32-bit IME. User-context apps run as the test user instead.
4. Enforce `max_install_minutes`. On timeout, record the process tree (which process is waiting) and a
   screenshot, then kill it.
5. Evaluate the detection rules with our own evaluator (MSI product code and version, file, registry, script)
   with the same 32/64-bit semantics as Intune.
6. Optional smoke test: start the main executable for a few seconds and check that it stays alive and no
   loader error ("VCRUNTIME140.dll was not found") appears.
7. Run the uninstall command, evaluate detection again (it must now be false).
8. Collect logs (`C:\Windows\Temp\*.log`, MSI verbose logs), new Add/Remove Programs entries, new services and
   shortcuts, then stop the VM and delete the overlay.

### Result (sketch)

```json
{
  "image": "win11-bare",
  "install": {"exit_code": 0, "interpreted": "success", "duration_s": 74, "timed_out": false},
  "detection_after_install": {"detected": true, "rules": [{"index": 1, "detected": true, "detail": "MSI {…} 5.2.0 found"}]},
  "smoke_test": {"started": true, "alive_after_s": 10, "loader_errors": []},
  "uninstall": {"exit_code": 0, "interpreted": "success", "duration_s": 21},
  "detection_after_uninstall": {"detected": false},
  "reboot_requested": false,
  "arp_entries_added": ["Acme Viewer 5.2"],
  "services_added": [],
  "logs": ["acme-install.log", "msi-install.log"],
  "screenshots": ["timeout.png"]
}
```

## Integration in the packager

- **Phase 1**: a *Test in VM* button on the result page. The test runs after packaging, the report is added
  to the result page and the README. No extra AI cost, easy to understand.
- **Phase 2**: a `test_in_vm` tool for the agent. It may test, read the result, fix the package and test again,
  limited to two test rounds per job. `finish` records which image the package was verified on.
- **Dependency check**: when a run on `win11-bare` fails or the smoke test shows a loader error, run again on
  `win11-runtimes`. A pass there confirms a dependency; the agent adds it to `dependencies` with evidence.

## Security

- Every run starts from a clean overlay and the overlay is deleted afterwards; nothing persists.
- No credentials, tokens or shares inside the VM. The package comes in on a read-only ISO.
- Network: internet only (some installers download components), no access to the LAN or the worker host.
- Hard timeouts per step and per run, CPU/RAM limits per VM, a cap on parallel runs.
- The worker only talks to its configured packager over HTTPS and only accepts packages from it.

## Hardware

- CPU with VT-x/AMD-V. If the Debian machine is itself a VM, nested virtualisation must be enabled.
- About 4-8 GB RAM and 2-4 vCPUs per Windows VM; 32 GB RAM allows 2-3 parallel runs.
- SSD storage: 40-60 GB per golden image, overlays stay small.

## Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1. Runner foundation | Plugin registry, settings page with admin key, encrypted secrets, generated SSH keys, host-key pinning, PowerShell harness (SYSTEM, 32-bit, detection, uninstall, ARP/service diff, logs), *Run test* on the result page, report in UI and zip, runner type *Windows machine* with reset via URL or SSH command | **done** |
| 2. Linux VM host | Runner type for Debian/Ubuntu + QEMU/KVM: setup script, `ip-vmhost` helper (forced SSH command), Packer images (`win11-bare`, `win11-runtimes`), qcow2 overlays, package CD, guest agent, isolated network, screenshots, parallel slots, image choice per test | **done** |
| 3. Agent loop | `test_package` tool, "test while packaging" option (runner and image per job), max. test runs per job (`AGENT_MAX_TESTS`), bare vs runtimes comparison to confirm dependencies, app smoke test with loader errors, verification of the delivered package in README and UI | **done** |
| 4a. User context and restarts | Install behavior *User* as the logged-on standard user (scheduled task with the user's token, detection as the user, per-user ARP), restarts by return code and restart behavior with a resumable harness, installer-initiated restarts detected, standard autologon user in the Packer images, periodic screenshots | **done** |
| 4b. Proxmox and live view | Runner type *Proxmox VE* (API token, linked clones of templates in a pool, package ISO, guest agent, pinned API certificate, setup script with minimal roles), live view of the test screen for all runners (also while the AI tests), Packer `--output` for Proxmox templates | **done** (not yet on a real cluster) |
| 4c. More extras | Windows Sandbox mode (needs a spike), pull-based agent for hosts behind NAT, Hyper-V runner type, end-to-end check in a real Intune test tenant | next |

## Open questions

- Which host: physical Debian machine or a VM (nested virtualisation)? How much RAM/CPU?
- Licensing of the test images (evaluation media vs company licences).
- Should tests run automatically for every job or only on request (cost, queue length)?
- Which Windows versions and runtime sets are worth maintaining as images?
