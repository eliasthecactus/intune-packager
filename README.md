# Intune Packager

> **Disclaimer:** AI was used heavily in this project.

Web app that turns installers, scripts or just a product description into a ready-to-upload
**Intune Win32 app**. An AI agent analyses the files, researches silent parameters on the web and
returns a zip with:

- `<App>-<Version>.intunewin`: built natively, same format as Microsoft's IntuneWinAppUtil
- install and uninstall commands, install behavior, restart behavior, return codes
- detection rules (MSI, file, registry or a `detect.ps1` script) and requirements
- generated wrapper scripts (`install.ps1` / `uninstall.ps1`) when they are needed
- `logo.png`, taken from the installer icon or the vendor's logo
- `README.md` with every Intune portal field, notes, warnings, open points and sources
- `intune-app.json` with the same data in machine-readable form

If a silent deployment isn't possible, the app says so, explains why and lists what would be needed.

Driver packages (printer and other PnP drivers) are staged with `pnputil` and registered with `Add-PrinterDriver`.
The agent reads who signed each driver catalog (`.cat`). If it's signed only by the vendor and not by Microsoft
(WHQL), `install.ps1` first adds the verified signer certificate to the machine's Trusted Publishers store, because
`pnputil` fails as SYSTEM otherwise. The generated README warns that this trust is machine-wide.

### Dependencies

Many apps only install or start when a prerequisite is already on the device: Visual C++ runtimes, .NET
Framework or .NET (Desktop / ASP.NET Core) runtimes, Java, Edge WebView2, DirectX runtime, ODBC drivers or another
product of the same vendor. The packager finds them (PE imports, .NET target frameworks, `*.runtimeconfig.json`,
MSI launch conditions, MSIX package dependencies, vendor documentation) and shows them at the top of the result
and the README: what is needed, which version and architecture, what happens without it (install fails, app does
not start, some features break), an official download and a detection hint.

Prerequisites are **not bundled** into the package by default. Package each one as its own Win32 app and add it
to the app under *Dependencies* with *Automatically install*, so it is deployed once and shared by all apps that
need it. If you do want them inside the package, tick *Bundle prerequisites into the package* or ask for it in
the description.

### Remediation mode

Switch the toggle on the start page to **Remediation** to create an
[Intune Remediation](https://learn.microsoft.com/en-us/intune/device-management/tools/deploy-remediations) instead.
Describe what should be checked and fixed (optionally add existing scripts, logs or `.reg` exports as reference)
and you get a zip with:

- `detect.ps1`: exits 1 when the issue is found, 0 otherwise, with one short status line for the Intune report
- `remediate.ps1`: fixes it and exits 0 or non-zero (left out for detection-only packages)
- `README.md` with the portal fields (run as logged-on user, signature check, 64-bit PowerShell), a suggested
  schedule, how it works, test steps, warnings and license prerequisites
- `remediation.json` with the same data in machine-readable form

The result is checked before it's accepted: correct exit codes, no reboot commands, no `Read-Host` or other
prompts, and no placeholders. Scripts are saved as CRLF UTF-8 without BOM, unless they contain non-ASCII
characters and no signature check is enforced (Windows PowerShell 5.1 needs the BOM in that case).

## Quick start (Docker)

A prebuilt image for amd64 and arm64 is published to `ghcr.io/eliasthecactus/intune-packager`. Pick one of the
commands below, fill in your key and open https://localhost:8000. The app serves HTTPS with its own self-signed
certificate (see [HTTPS](#https)), so the browser asks you once to accept it. `SHARED_KEY` is optional but
recommended as soon as anyone else can reach the port. All other settings from [.env.example](.env.example) can be added with more `-e`
flags.

**OpenRouter**

```bash
docker run -d --name intune-packager -p 8000:8000 \
  -v intune-packager-data:/data --restart unless-stopped \
  -e LLM_PROVIDER=openrouter \
  -e OPENROUTER_API_KEY=sk-or-... \
  -e OPENROUTER_MODEL=deepseek/deepseek-v4.1-flash \
  -e SHARED_KEY=change-me \
  ghcr.io/eliasthecactus/intune-packager:latest
```

**Microsoft Foundry with DeepSeek**

```bash
docker run -d --name intune-packager -p 8000:8000 \
  -v intune-packager-data:/data --restart unless-stopped \
  -e LLM_PROVIDER=foundry \
  -e FOUNDRY_RESOURCE=my-foundry-resource \
  -e FOUNDRY_API_KEY=... \
  -e FOUNDRY_MODEL=DeepSeek-V4.1-Flash-1017 \
  -e SHARED_KEY=change-me \
  ghcr.io/eliasthecactus/intune-packager:latest
```

**Microsoft Foundry with ChatGPT**

```bash
docker run -d --name intune-packager -p 8000:8000 \
  -v intune-packager-data:/data --restart unless-stopped \
  -e LLM_PROVIDER=foundry \
  -e FOUNDRY_RESOURCE=my-foundry-resource \
  -e FOUNDRY_API_KEY=... \
  -e FOUNDRY_MODEL=gpt-6.1-sol \
  -e SHARED_KEY=change-me \
  ghcr.io/eliasthecactus/intune-packager:latest
```

For Foundry, `FOUNDRY_RESOURCE` is the `<name>` in `https://<name>.services.ai.azure.com` and `FOUNDRY_MODEL` is
the name of your deployment, so use whatever you named it in the Foundry portal. GPT deployments use the Responses
API and DeepSeek deployments use chat completions, picked automatically from the name (see [AI provider](#ai-provider)).

To build it yourself instead:

```bash
cp .env.example .env        # add your AI provider key, optionally SHARED_KEY
docker compose up -d --build
```

## Quick start (local)

Requires Python 3.12 or newer, `7zz`/`7z`, `msitools` and optionally `innoextract`. On macOS: `brew install sevenzip msitools innoextract`.

```bash
python -m venv .venv && .venv/bin/pip install -r requirements.txt
set -a; source .env; set +a
.venv/bin/python -m app.serve        # https://localhost:8000 (TLS=off for plain http)
```

## AI provider

Choose the provider with `LLM_PROVIDER`.

| Provider | Variables | Notes |
|---|---|---|
| `openrouter` | `OPENROUTER_API_KEY`, `OPENROUTER_MODEL` (default `deepseek/deepseek-v4.1-flash`) | Any OpenRouter model that supports tool calling |
| `foundry` | `FOUNDRY_RESOURCE` or `FOUNDRY_ENDPOINT`, `FOUNDRY_API_KEY`, `FOUNDRY_MODEL` (deployment name, default `claude-opus-5-5`) | The API is picked from the deployment name, see below. |

On Foundry, `FOUNDRY_API_STYLE=auto` picks the API from the deployment name:

| Deployment name | API |
|---|---|
| `claude-*` | Anthropic Messages API through the official `anthropic` SDK (`AnthropicFoundry`) |
| `gpt-*`, `o3*`, `o4*`, `codex-*` | OpenAI Responses API (`/openai/v1/responses`). Reasoning is kept between tool calls, and some models such as the codex and pro models only work here. |
| anything else (DeepSeek, Llama, Mistral, Grok, …) | Chat completions (`/openai/v1/chat/completions`) |

If you named a deployment differently, set `FOUNDRY_API_STYLE=anthropic`, `responses` or `chat` yourself.

Optional Foundry settings:

- `FOUNDRY_FALLBACK_MODEL`: a second deployed Claude model that takes over if the main model refuses a request.
- `FOUNDRY_AUTH_HEADER=bearer`: for OpenAI-style endpoints that expect `Authorization: Bearer`.
- `FOUNDRY_API_VERSION`: only for legacy endpoints that still need it.

`CLAUDE_EFFORT` (default `high`) sets the effort level for Claude models. `OPENAI_REASONING_EFFORT` does the same
for OpenAI models on the Responses API (empty = model default).

## Access protection

If `SHARED_KEY` is set, users must enter the key before they can use the app. After login the session lives in an
HttpOnly, SameSite=Strict cookie. API clients can send `X-Access-Key: <key>` instead. Failed logins are slowed down
and limited per IP address. Without `SHARED_KEY` the app is open to everyone who can reach it.

## HTTPS

The app always serves HTTPS, also on a plain `docker run`. On the first start it creates a self-signed certificate in
`DATA_DIR/tls` (`cert.pem`, `key.pem`), valid for 2 years. It checks the certificate every 6 hours and creates a new
one, again valid for 2 years, 30 days before it expires; the running server switches to it without a restart. The key
stays the same. Plain `http://` on the port does not work.

- Set `TLS_HOSTNAMES` to the names and IP addresses you open the app with (e.g. `packager.lab.local,192.168.1.50`).
  They go into the certificate (besides `localhost`), so you can trust it on your machines: import `cert.pem` from the
  volume into the browser or the system's trust store. Changing `TLS_HOSTNAMES` creates a new certificate.
- The log shows the certificate's SHA-256 fingerprint on every start, to compare with what the browser shows.
- Your own certificate: `TLS_CERT_FILE` and `TLS_KEY_FILE` (PEM, mounted into the container). The app loads them
  again when the files change, e.g. after your ACME client renewed them.
- Behind a reverse proxy, either let the proxy talk to `https://` upstream (and skip certificate verification for the
  self-signed one) or set `TLS=off` for plain HTTP between proxy and app. The proxy must allow large request bodies,
  e.g. `client_max_body_size 4g;` in nginx, and long timeouts for uploads.

Session cookies are marked Secure over HTTPS (`COOKIE_SECURE=auto`).

## Web research

With `SEARCH_PROVIDER=auto` the app uses the first configured provider in this order:
Tavily (`TAVILY_API_KEY`), Brave (`BRAVE_API_KEY`), SearXNG (`SEARXNG_URL`), DuckDuckGo.
DuckDuckGo needs no key but often rate-limits servers, so for regular use configure one of the others.

The agent can read web pages and download installers and logos, over https only. Requests to private or internal
addresses are blocked (SSRF protection) unless `ALLOW_PRIVATE_URLS=true`.

## How it works

1. Uploads are stored per job, and folder structure is preserved.
2. Static analysis runs; **files are never executed**:
   - PE version info, architecture, signature, manifest
   - installer framework detection (Inno, NSIS, WiX Burn, InstallShield, InstallAnywhere, Squirrel, …) with silent-switch hints
   - MSI properties and tables, MSIX manifest, archive listings
   - prerequisite hints from PE imports, .NET target frameworks, runtimeconfig files, MSI launch conditions and
     MSIX package dependencies (app-local runtimes, self-contained .NET apps and setup stubs are filtered out)
   - icon extraction
3. The agent works with tools. It can:
   - inspect files, extract archives and self-extractors, query MSI tables and search strings
   - scan extracted app files for prerequisites
   - search the web, read pages and download files
   - write wrapper scripts into the package, copy extracted files into it and delete junk
   - choose a logo
4. It calls `finish` with a structured result. The server validates it (setup file exists, commands without
   placeholders, detection rules complete, no prerequisite installers added to the package unless bundling was
   requested) and sends problems back to the AI to fix.
5. The server builds the `.intunewin`, renders the README and zips everything. Uploaded and extracted files are
   deleted after the job, and results expire after `JOB_TTL_HOURS`.

## Limits and settings

| Variable | Default | |
|---|---|---|
| `MAX_UPLOAD_MB` | 4096 | Max. upload per job |
| `DOWNLOAD_MAX_MB` | 2048 | Max. size of files the AI downloads |
| `MAX_CONCURRENT_JOBS` | 2 | Further jobs wait in a queue |
| `AGENT_MAX_STEPS` | 60 | AI tool-call rounds per job |
| `AGENT_MAX_TESTS` | 3 | Test runs the AI may start per job (*Test while packaging*) |
| `JOB_TTL_HOURS` | 24 | Results are deleted afterwards |
| `DATA_DIR` | `./data` (`/data` in Docker) | Job storage, runner settings (`packager.db`), HTTPS certificate (`tls/`) |
| `PUID`, `PGID` | `10001` | Docker: uid/gid the app runs as. For a bind mount like `./data:/data`, set them to the folder's owner (`id -u`, `id -g` on the host). Files in the data folder with another owner are handed to this user on start. Root (0) is refused |
| `ADMIN_KEY` | empty | Key for the settings page (test runners). Empty = the access key is enough |
| `SECRET_KEY` | empty | Encrypts runner secrets. Empty = a key file `DATA_DIR/secret.key` is created |
| `TEST_MAX_MINUTES` | 180 | Upper limit for one test run |
| `TLS` | `self-signed` | `self-signed` (own certificate, renewed automatically), `off` (plain HTTP behind a proxy) |
| `TLS_HOSTNAMES` | empty | Names/IPs for the self-signed certificate besides `localhost`, comma separated |
| `TLS_CERT_FILE`, `TLS_KEY_FILE` | empty | Your own certificate and key (PEM), reloaded when they change |
| `HOST`, `PORT` | `0.0.0.0`, `8000` | Listen address of `python -m app.serve` |

Jobs are kept in memory, so a restart forgets running and finished jobs.

## Security notes

- Uploaded files and web content go to the configured AI provider as text: analysis results, file contents and
  page text. Do not upload anything that must not leave your environment.
- File contents and web pages could contain prompt-injection attempts. The agent is told to treat them as data. Its
  tools only work inside the job folder, and web access is limited to public https URLs. Still, **review the
  generated scripts before you deploy them.**
- Every result is AI-generated. Test it on a pilot device before deploying broadly.

## Test on a real Windows

Add a **test runner** under *Settings* and every finished package gets a *Run test* button. The runner installs
the package on a Windows machine the way Intune does (32-bit context, as SYSTEM in session 0, or as the logged-on
standard user for install behavior *User*), restarts Windows when the return code asks for it, checks the
detection rules, uninstalls it, checks again and shows a report with exit codes, changes and logs. The report is added to
the zip. Runners are plugins. Built in:

- **Windows machine**: a PC or VM you provide, over SSH, optionally reset to a snapshot before each test.
- **Linux VM host**: a Debian/Ubuntu machine with QEMU/KVM. Every test runs in a fresh Windows VM that is thrown
  away afterwards, several tests can run in parallel, and users can pick the image (e.g. `win11-bare` or
  `win11-runtimes`). Images are built with the Packer template in [vmhost/packer](vmhost/packer).
- **Proxmox VE**: every test runs in a fresh clone of a Windows template on your Proxmox, only over the API with a
  token that can just clone the templates and manage the test VMs in one pool.

While a test runs, **Show the screen** gives a live view of the test machine.

With **Test while packaging** on the upload form, the AI tests the package itself before it finishes: it reads
the result, fixes what failed and tests again (max. `AGENT_MAX_TESTS` runs). It also starts the app briefly to
catch missing DLLs or runtimes, and with a bare and a runtimes image it can confirm dependencies. The README says
whether exactly the delivered package passed.

See [docs/test-runners.md](docs/test-runners.md).

## Roadmap

- **Extras for the test runners**: Windows Sandbox, a pull-based agent for hosts behind NAT, a Hyper-V runner,
  an end-to-end check in a real Intune tenant. See the [concept and roadmap](docs/vm-test-worker.md).

## License

[MIT](LICENSE)
