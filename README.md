# <img src="forticheck/reporting/forticheck.svg" alt="" width="42" height="42"> FortiCheck

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)

**Security Analysis for FortiGate Firewalls**

FortiCheck is a powerful, offline static analysis tool designed to uncover security risks, misconfigurations, and attack paths in FortiGate firewall configurations. Unlike simple compliance checkers, FortiCheck builds a graph-based model of your network to understand the *intent* and *impact* of your policies.

---

## Key Features

*   **Deep Policy Analysis:** Detects shadow rules, redundancy, and ordering anomalies.
*   **Attack Path Simulation:** Simulates multi-hop attack vectors (e.g., Internet → DMZ → Internal) using graph theory.
*   **Exposure Analysis:** Identifies internal assets exposed to the Internet or other untrusted zones.
*   **User & VPN Auditing:** accurate checks for MFA violations, weak VPN encryption (DES/3DES/MD5), and legacy IKEv1 usage.
*   **Security Profile Gaps:** Finds policies missing critical security profiles (IPS, AV, Web Filter).
*   **Control Plane Hardening:** Scores administrator trust hosts, WAN management exposure, remote logging, SNMP, SSL-VPN, DoS and local-in policy, IPsec strength, VIP management ports, and inspection coverage.
*   **Identity and Platform Coverage:** Reads identity and ISDB policy fields, UTM state, security-profile content, LDAP/RADIUS/TACACS+, FSSO, SAML, API users, SSL-VPN portals, HA hardening, automation stitches, explicit proxy, wireless SSIDs, certificates, application/DLP/WAF profiles, multicast and central SNAT, BGP/OSPF authentication, DHCP and DNS on WAN, Security Fabric, and GRE or IKEv1 tunnels.
*   **Network, NAT and Secret Hygiene:** Detects interface subnet overlaps, duplicate VLAN IDs, cleartext internal management, dangling policy/zone/group/route/VIP references, invalid routes and unreachable gateways. Audits VIP conflicts, wide port forwards, unreferenced VIPs and undefined IP pools. Reports plaintext credential fields, embedded private keys and weak SNMP communities without ever repeating secret values. CLI, HTML/JSON/PDF reports, Excel/Word exports and the portal inspection view share the same results, and the portal can download the CLI remediation script.
*   **Firmware Vulnerability Matching:** Reads the FortiOS model, build and version from the backup header and lists known CVEs whose NVD version ranges affect that release, including CVSS, CWE, CISA KEV status, affected ranges and Fortinet/NVD links. Results appear as findings, in the portal Vulnerabilities view and in HTML/JSON/PDF/Excel/Word exports. The bundled feed is built from NVD CVE API 2.0 and CISA KEV; set `FORTICHECK_VULNDB` to use a local feed file.
*   **Password and Advanced Analysis Views:** The **Users** and **Coverage** views show the configured system password policy (status, minimum length, character classes, complexity and expiry) alongside per-user assignments. **Advanced analysis** findings are clickable and open a detail dialog with the related firewall rules, selectors, logging, schedule and governance fields. Firmware CVEs open a detailed portal dialog with CVSS vector, CWE, KEV metadata, affected ranges, remediation and references. Overview cards navigate to the matching analysis section rather than a generic archive page.
*   **Context-Aware Risk Scoring:** Assigns a risk score (0-100) to every finding based on exposure, asset sensitivity, and trust levels.
*   **Professional Reporting:** Generates a self-contained, interactive HTML dashboard suitable for C-level executives and technical teams. MITRE ATT&CK techniques and tactics in findings are clickable links that open the matching attack.mitre.org page in a new tab. Portal navigation and card headings use original FortiCheck SVG marks bundled with the application.

## Installation

### Quick Linux setup

From the project directory run

```sh
./install.sh
forticheck
```

The POSIX shell installer reads dependencies from `pyproject.toml`, creates or reuses `.venv`, checks packages and creates a `~/.local/bin/forticheck` link. It preserves existing files and shell profiles. If your shell cannot find the command, run the `export PATH` line printed at the end of setup or use `.venv/bin/forticheck --help` directly. Set `FORTICHECK_PYTHON` or `FORTICHECK_VENV` to override the interpreter or environment path.

- Setup prints a short summary. Run `./install.sh --verbose` for details and examples. Save command help with `forticheck --help > forticheck-help.txt`.
- After an earlier installation, run `./install.sh --link-only` from the project root to create the link without downloading packages. If Zsh changed into the nested `forticheck` directory, run `cd ..` first.
- Use `./install.sh --no-link` to skip creating a launcher. Activate the virtual environment with `. .venv/bin/activate`.

- `--dev` includes test tools. `--demo` creates a new `forticheck-demo.*` directory with HTML, JSON, a PDF of the HTML report, and help for all commands. PDF export prints the same HTML report and needs Chromium or Google Chrome. Set `FORTICHECK_CHROMIUM` if the browser is not on `PATH`.
- Setup requires root or sudo access. When you run `./install.sh` as a regular user, the script checks your privileges with `sudo -v` at startup. This check also applies to `--no-system` and `--link-only`.
- The script looks for Python 3.11+ with venv, virtualenv or uv. When needed it tries apt-get, apk, zypper, dnf, microdnf, yum, pacman, xbps-install or emerge. Use `--no-system` to skip system package installation. Package availability depends on distribution and architecture. Setup needs access to package sources. Reports work offline.

### Local web portal and SQLite

Run `forticheck` to start the local server and open the [portal](http://127.0.0.1:8787) in your browser once it is ready. If no browser opens, use the address printed in your terminal. Press `Ctrl+C` to stop. Use `forticheck serve` to skip the browser.

When there are no accounts, FortiCheck creates `admin` and a random password. `forticheck serve` prints the current admin username and password. Change your own password from the key button in the top bar after signing in. Subsequent launches keep the same account and print the current password again.

**Two-factor authentication (MFA)** is off for new accounts in both Docker and local installations. Sign in with your username and password. To enable MFA, click the shield icon in the top bar and choose **Two-factor authentication → Start setup**. Add the secret to your authenticator app, enter the six-digit code and click **Enable**. On future sign-ins, the portal asks for a code after verifying your password.

Redirected output disables initial password generation. For unattended startup, first run `forticheck account --name admin` in a terminal to set a 12–256 character password. This command also resets an existing administrator’s password.

Turkish and English are available for the portal and its exports.

![FortiCheck portal overview with a synthetic six-device fleet](img/portal.png)

The screenshots in this section use synthetic device names, sample backups, and generated history. They do not show a production firewall.

1. Upload a backup with a consistent device name. Optionally adapt the [example register](governance.example.yaml) and include it with the backup. Keep the same scope when comparing uploads. Import runs the same security analysis as `forticheck analyze`, records finding actions, and stores the report in **Analyses**. Optional zone-trust YAML, custom rules, baseline, HA peers, certificates, minimum severity and a trusted SHA-256 can be included.
2. Enter asset, license and support dates under **Devices**. Compare the last two observations. The chart uses each reporting device’s last measurement per month for the last 12 observed months. Auditors and admins can delete a device and its analyses from **Devices**, or delete a single analysis from **Analyses**.
3. Use **Analyses** to run `analyze`, `manage`, `diff` or a backup-only rule review with the same options as the CLI, including target IP lists, only-target filtering, accepted-risk YAML, every VDOM and optional encrypted backup retention. Import existing HTML/JSON reports, open a stored scan as a visual inspection view with topology, change, what-if, IPv6, VDOM, risk, severity, category, CIS, **Vulnerabilities** (FortiOS version CVE matches with KEV flags and NVD/Fortinet links), path, exposure, target and rule-inventory charts, then download HTML, JSON, PDF, Excel or Word. CLI `analyze`, `manage` and `diff` also publish into this archive unless `--no-portal` is set. `forticheck analyze --all-vdoms` also scores every VDOM in a nested backup.

**Portal screens**

| Sign in | Devices |
|---|---|
| ![Portal sign-in](img/portal-login.png) | ![Synthetic device comparison](img/portal-devices.png) |

| Governance trend | Analysis archive |
|---|---|
| ![Governance trend and evidence coverage](img/portal-trend.png) | ![Analysis archive with synthetic scans](img/portal-archive.png) |

| New analysis | Inspection overview |
|---|---|
| ![Analyses run form](img/portal-analyses.png) | ![Analysis risk and severity charts](img/portal-analysis.png) |

| Findings | Attack paths |
|---|---|
| ![Finding list with CVE details](img/portal-findings.png) | ![Attack-path topology](img/portal-paths.png) |

| Exposure | Rule review |
|---|---|
| ![Zone exposure matrix](img/portal-exposure.png) | ![Rule review flags](img/portal-rules.png) |

| Hardening | Vulnerabilities |
|---|---|
| ![Control-plane hardening](img/portal-hardening.png) | ![Firmware CVE matches](img/portal-vulnerabilities.png) |

| Tasks | Reports |
|---|---|
| ![Finding tasks](img/portal-tasks.png) | ![Fleet report export](img/portal-reports.png) |

![Scheduled reports](img/portal-schedules.png)

**Device history and rule review**

**Devices** opens with the entire fleet. Select a device name for its exact report history. Check **Archived** for archived records or choose **Show all devices** to clear the device filter. Use distinct device names for different appliances.

Under **Analyses → Open → Rule review**, filter by VDOM, ID, name, object or service. Expand a policy to inspect its earlier matches and recorded findings. **Analyses → Rule review** can audit a backup without a full security scan. Older JSON reports show saved policies and findings. Optional encrypted backup retention, off by default, keeps a backup for 30 days so a scan can be rerun or a what-if scenario recalculated.

```sh
forticheck rules -c tests/samples/rule_review.conf --check action-conflict
forticheck rules -c tests/samples/rule_review.conf --vdom root --policy 3 -f json
forticheck analyze -c tests/samples/rule_review.conf -f both -o review.html
```

- `rules` prints offline results to stdout. Both `analyze` and `manage` include `management.rule_audit`. CLI `analyze` and `manage` still write the requested local format. The portal archive always stores HTML, JSON and PDF so a stored scan can be opened as a visual inspection view. CLI `diff` writes JSON, HTML and PDF.
- Comparisons use unordered input and output interface, source, destination and service lists, plus schedules, negation and selected qualifiers. They flag different decisions for matching selectors, duplicates, treatment differences, one-selector variants and differently named objects with the same resolved contents. Each relationship shows an earlier example. Live reachability is outside this comparison.
- Explicit `any` and `all` on permits and explicitly disabled traffic logging and UTM have separate labels. Additional conditions can still restrict a rule with five wildcards. Disabled or incomplete rules do not participate in matching. These labels do not change CIS or risk scores.
- **Deadlines** separately reports [policy expiry](https://docs.fortinet.com/document/fortigate/7.6.0/administration-guide/656084/firewall-policy) and directly referenced [one-time schedules](https://docs.fortinet.com/document/fortigate/8.0.0/cli-reference/260188243/config-firewall-schedule-onetime) on enabled policies. UTC fields take precedence. Local dates are compared to the report UTC day without timezone conversion. The default `expiry_warning_days` is 30.
- **SD-WAN** shows explicit health-check assignments for enabled members. [`set members 0`](https://community.fortinet.com/fortigate-3/technical-tip-the-meaning-of-zero-value-in-performance-sla-sd-wan-members-153854) includes all members. This does not measure live links or SLA performance.

**Roles and storage**

- A `viewer` has read-only access to masked data, including analysis details. An `auditor` can also import, edit devices and records, and export analysis files. An `admin` manages accounts and branding and can read the audit log.
- The portal stores devices, observations, tasks, accounts, sessions, audit records and scheduled reports in `.forticheck/portal.sqlite`. Portal analyze and manage runs also write management history to `.forticheck/portal.history.sqlite` and load accepted-risk files placed beside that database. Raw backups stay out of the database unless encrypted retention is requested. Keep this file, the adjacent key file and all exports private. Set `FORTICHECK_DB` to an absolute path or use the same `--db` path for every command when working from different directories. CLI `--history` uses a separate file.
- **Tasks**, **Reports** and, for administrators, **Schedules** pages complement the workspace. Tasks provides filtering, editing, overdue selection and CSV export. Reports exports the fleet or one device in HTML, PDF, Excel and Word from the same masked or unmasked data. Schedules creates, pauses, resumes and cancels scheduled reports, runs due jobs immediately, and downloads generated artifacts. Each schedule keeps its latest 12 masked reports locally, at intervals of 1–365 days. Scheduling never fetches backups from devices. Set `FORTICHECK_WEBHOOK_URL` and/or `FORTICHECK_SMTP_HOST` (with `FORTICHECK_SMTP_PORT`, `FORTICHECK_SMTP_USER`, `FORTICHECK_SMTP_PASSWORD`, `FORTICHECK_SMTP_FROM`, `FORTICHECK_SMTP_TO`, `FORTICHECK_SMTP_TLS`) to deliver generated reports through a webhook or SMTP. Delivery failures are logged without losing the local report.
- Every signed-in user can change their own password and optionally enroll an RFC 6238 TOTP authenticator from the top bar. Administrators can revoke other active sessions from **Users**, and export or restore a consistent SQLite snapshot under **Data management**. Schema changes are tracked in `schema_meta`; restore validates the uploaded database before replacing portal data. When Chromium is unavailable, uploads and diffs still succeed with HTML and JSON outputs and mark PDF as unavailable instead of failing the whole run.
- `GET /api/health` is unauthenticated for local health checks and reports application version, scheduler state and database reachability. The Docker Compose health check uses this endpoint.

**Measurements and report scope**

- **Reports** uses the device or fleet selected in the top bar. Risk and CIS are averages across devices with a measurement. Finding and CVE match counts are sums. Unique CVEs require identifiers in all relevant observations.
- Open an **Analyses** record to choose the original files, executive summary or technical report. HTML, PDF, Excel and Word share one table projection for each generated profile. Headings and interface terms follow the selected language. Stored finding text, JSON and original archived files are preserved.
- A severity filter limits visible findings. Scores cover the full assessment. Change tracking skips incompatible scopes and filtered legacy exports without a complete finding index. Management imports retain the last security scores and their measurement time.
- Optional encrypted retention includes baseline, HA peer and external certificate files. Reruns require the original key file. Restore validates a temporary copy first and keeps one server-side recovery snapshot of the current database as `portal.sqlite.previous`. Back up the separate history database and key file independently. Reset also removes the recovery snapshot.

**Control mappings**

The reporting API associates documentation coverage with [ISO 27001 A.8.9](https://www.isms.online/iso-27001/annex-a-2022/8-9-configuration-management-2022/), governance coverage with [NIST CSF PR.PS-01](https://nvlpubs.nist.gov/nistpubs/IR/2025/NIST.IR.8183r2.ipd.pdf#page=52), and recorded approvals and current review dates with [PCI DSS 1.2.2 and 1.2.7](https://listings.pcisecuritystandards.org/documents/PCI-DSS-v3-2-1-to-v4-0-Summary-of-Changes-r1.pdf#page=9). New reports check whether the [last review](https://listings.pcisecuritystandards.org/documents/PCI-DSS-v4-0-SAQ-A-EP.pdf#page=17) was within six calendar months at upload and the next review was scheduled and not overdue. Earlier intervals are unverified. Ownership is an additional internal control. Rates use each device’s last upload. Closing tasks or granting exceptions does not change evidence. These indicators do not certify compliance.

**Local API and development**

See `/openapi.json`. Include `X-FortiCheck: 1` on write requests. Send `name` and `password` as JSON to `POST /api/login`. If MFA is enabled and the code is missing, the server returns `401` with `{"detail":"totp_required"}`. Repeat the request with the six-digit code as a string in the `code` field. Reuse the session cookie returned on success.

- `GET /api/dashboard?compact=true` returns summaries without task rows. Use `view=accounts` or `view=schedules` for admin pages. Omitting parameters retains the full response.
- `GET /api/tasks?offset=0&limit=50` accepts `device`, `status`, `late` and `q` filters. The maximum page size is 500.
- `GET /api/analyses/{id}/files/{fmt}?lang=en&profile=technical` exports a stored assessment. Profiles are `archive`, `technical` and `executive`.
- `POST /api/import` takes multipart fields `name`, `backup` (up to 8 MB) and optional `metadata_file` (up to 512 kB), `zones_trust`, `rules`, `baseline`, `peers`, `certificates`, `min_severity`, `checksum`, `targets`, `exceptions`, `targets_text`, `only_target`, `vdom`, `all_vdoms` and `retain_backup`.
- `GET /api/analyses` lists analyze, manage and diff reports. Use `?device=1` to filter by exact device ID. `GET /api/analyses/{id}` returns the stored JSON for in-portal review. `POST /api/analyses/analyze`, `/manage`, `/diff`, `/import` and `/rules` run the same pipelines as the CLI. Analyze downloads also include generated `xlsx` and `docx`; `GET /api/analyses/{id}/bundle` returns a ZIP of available formats. `POST /api/analyses/{id}/what-if` accepts one or more `policy_id` fields and `/rerun` need a retained backup. `DELETE /api/analyses/{id}` removes one analysis. `DELETE /api/devices/{id}` removes a device, its observations, tasks, schedules and analyses. `DELETE /api/schedules/{id}` cancels one schedule and removes its generated files.
- `GET /api/compliance/{control}` returns policy evidence for `documentation`, `governance`, `approval`, `ownership` or `reviews`.
- `PUT /api/tasks/{key}` requires the current `version`. Refresh stale records before editing again.
- `POST /api/password` changes the signed-in user password after verifying the current one. `DELETE /api/accounts/{name}/sessions` revokes other sessions for an account. `GET /api/audit` supports `actor`, `event`, `q`, `start`, `end`, `offset` and `limit` filters. `GET /api/backup` downloads a consistent SQLite snapshot and `POST /api/restore` validates and restores one.
- `GET /api/reports/{fmt}?lang=en&audience=technical&masked=true` accepts `html`, `pdf`, `xlsx` or `docx` and generates the same projection for the selected device or fleet.

The default listener is local. Set `FORTICHECK_HTTPS=true` for secure cookies when using HTTPS. `FORTICHECK_HOSTS` accepts a comma-separated list of allowed hostnames. The package includes a built frontend. After changing its source run `cd frontend && npm ci && npm run build`.

### Web portal with Docker Compose

```sh
docker compose build
docker compose run --rm portal account --name admin
docker compose up -d --wait
```

[Open the portal](http://127.0.0.1:8787). SQLite lives at `/data/portal.sqlite` on the `portal-data` volume. `docker compose down` preserves data. Adding `-v` removes the volume. The image includes Chromium so portal and CLI PDF exports print the same HTML report.

### Management dashboard

```sh
forticheck manage -c sample_fortigate_all_findings.conf -f both -o management.html \
  --governance governance.example.yaml --device-key demo --history demo.sqlite \
  --executive-pdf executive.pdf
```

- `manage` provides inventory and governance reporting. `analyze` takes the same options. Nested VDOM backups are scored for the selected `--vdom` (default `root`). Repeated policy tables or structural errors trigger inventory-only output without security or CIS scores.
- `--baseline approved.conf` and repeatable `--ha-peer member.conf` compare policy order and selected fields for policies, interfaces, zones, routes, addresses, services and HA groups. See `forticheck/management/inventory.py` for the field list. Live cluster state and full file equality are outside this comparison.
- Supply a trusted, independent 64-character digest to `--expected-sha256`. Otherwise the checksum is only displayed. Structure or checksum failures produce a report, skip history and return a nonzero exit code.
- Coverage counts processed policy records divided by declared records. Governance measures the share of processed policies meeting naming, documentation, ownership, approval and review checks. Missing evidence is pending. Rates with no denominator are unavailable.
- Replace sample YAML values with your own records. Copy each exact exception target from **Action IDs**. Approval, reason and expiry are required. Exceptions remain valid through the UTC expiry date. They reduce pending counts without changing scores or erasing observations.
- Embedded public certificates and repeatable `--certificate` PEM/DER inputs are checked for calendar dates in UTC. Certificate chains are outside scope.
- Optional SQLite history stores latest inventory IDs and field digests, open action IDs and trend summaries per device and command mode. Use consistent device keys, scope and inputs. Existing actions count as opened on first observation. Closure means an item was no longer observed. Duration is the observed interval in days. Reports show the last 12 observed months. Treat the database, metadata and reports as confidential.

### Manual installation

Prerequisites: Python 3.11+

**Using requirements.txt**

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
pip install -r requirements.txt
pip install -e .
```

- `pip install -r requirements.txt` installs the runtime dependencies.
- `pip install -e .` installs FortiCheck in editable mode and registers the `forticheck` command. Use `pip install .` for a normal (non-editable) install.

**Using Poetry**

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
poetry install
```

**Install from GitHub**

```bash
pip install git+https://github.com/cumakurt/forticheck.git
```

For development (tests, linting), use Poetry or install with dev extras: `pip install -e ".[dev]"`.

## Docker

FortiCheck can be run in a container without installing Python or dependencies on the host. You only need Docker installed.

### Build the image

From the project root:

```bash
git clone https://github.com/cumakurt/forticheck.git
cd forticheck
make docker-build
# or: docker build -t forticheck:latest .
```

### Quick start

Place your FortiGate config in the current directory, mount it as `/workspace`, and run:

```bash
# Config and report in current directory (recommended)
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze -c sample_fortigate.conf -o /workspace/report.html
# Report: ./report.html
```

### Where reports are written

The container uses `/workspace` as the working directory. **You must mount your current directory** so the config file is visible and the report is written to your host:

| Goal | Mount | Config | Output |
|------|--------|--------|--------|
| Current directory | `-v $(pwd):/workspace` | `-c sample.conf` or `-c /workspace/sample.conf` | `-o /workspace/report.html` |
| `/tmp` on host | `-v /tmp:/tmp` | Config must be in `/tmp` | `-o /tmp/report.html` |

> **Note:** On some systems, writing to `/tmp` may cause permission errors. Prefer `/workspace` (current directory) for output.

### Example: Using Make

```bash
make docker-build
make docker-run CONFIG=sample_fortigate.conf
# Report: ./forticheck_report.html (default)

make docker-run CONFIG=sample_fortigate.conf OUTPUT=audit.html
# Report: ./audit.html
```

### Example: Report in current directory

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze -c /workspace/fortigate.conf -o /workspace/audit_report.html
# Report: ./audit_report.html
```

### Example: Report in /tmp

```bash
cp /path/to/fortigate.conf /tmp/
docker run --rm -v /tmp:/tmp forticheck:latest analyze -c /tmp/fortigate.conf -o /tmp/forticheck_report.html
# Report on host: /tmp/forticheck_report.html
```

### Example: HTML and JSON, custom trust, custom rules

Mount a directory that contains your config, optional `trust_levels.yaml`, and optional `custom_rules.yaml`. Output is written to the same directory.

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest analyze \
  -c /workspace/fortigate.conf \
  -o /workspace/audit \
  -f both \
  --zones-trust /workspace/trust_levels.yaml \
  --rules /workspace/custom_rules.yaml
# Creates: ./audit.html and ./audit.json
```

### Example: Config diff with Docker

Mount a directory containing both configs; output the diff JSON to the same directory.

```bash
docker run --rm -v "$(pwd):/workspace" forticheck:latest diff \
  --before /workspace/old.conf \
  --after /workspace/new.conf \
  -o /workspace/diff_result.json
```

### Docker run options summary

| Option | Description |
|--------|-------------|
| `--rm` | Remove the container after the run (recommended). |
| `-v $(pwd):/workspace` | Mount current directory; config and report paths use your local files. |
| `-v /tmp:/tmp` | Mount `/tmp` (optional) for output to host's `/tmp`. |
| `-c file.conf` | Config path (relative to `/workspace` when mounted). |
| `-o /workspace/report.html` | Output path; use `/workspace/` to write to current directory. |

## Usage

FortiCheck runs entirely offline. You only need a configuration backup file (`.conf`) from your FortiGate device.

### Commands

| Command | Description |
|---------|-------------|
| `forticheck analyze -c CONFIG [options]` | Analyze a FortiGate config and produce an HTML and/or JSON report. |
| `forticheck` | Start the local portal and open it in a browser. |
| `forticheck account --name admin` | Create or reset a local account. |
| `forticheck serve` | Start the web portal. |
| `forticheck run-due` | Generate due reports. |
| `forticheck manage -c CONFIG` | Build an offline management report. |
| `forticheck diff --before OLD --after NEW [-o OUTPUT]` | Compare two configs and output a JSON diff of policies. |
| `forticheck import-reports FILES...` | Archive existing FortiCheck HTML or JSON reports in the portal. |
| `forticheck --help` | Show main help. |
| `forticheck analyze --help` | Show all analyze options. |

### Basic analysis

```bash
forticheck analyze -c /path/to/fortigate.conf
```

By default, the report is saved as `{config_filename}_{date}_{time}.html` in the current directory (e.g. `fortigate_2025-02-13_143022.html`). Successful runs are also stored in the local portal archive. Use `--no-portal` to skip that copy, and `--db` or `FORTICHECK_DB` to choose the SQLite file.

### Analyze options (summary)

| Option | Short | Description |
|--------|-------|-------------|
| `--config` | `-c` | Path to FortiGate config file (required). |
| `--output` | `-o` | Report file path. Default: `{config_stem}_{YYYY-MM-DD_HHMMSS}.html`. |
| `--format` | `-f` | `html`, `json`, or `both`. Default: `html`. |
| `--zones-trust` | `-z` | YAML file with zone trust levels (0–100). |
| `--rules` | `-r` | YAML file with custom rules (forbid_service, require_security_profile). |
| `--min-severity` | | Only include findings with this severity or higher: `info`, `low`, `medium`, `high`, `critical`. |
| `--targets` | `-t` | File with target IP/CIDR addresses for bidirectional access analysis. |
| `--only-target` | | Analyze only rules that explicitly match addresses in `--targets`. |
| `--exceptions` | | YAML file of accepted risks to exclude from findings. If omitted, `exceptions.yaml` is loaded when present. |
| `--vdom` | | Analyze one VDOM in a nested backup. Default: `root`. |
| `--remediation` | | Write a FortiOS CLI remediation script next to the report. |
| `--verbose` | `-v` | Enable verbose logging. |

### Advanced usage examples

```bash
# HTML + JSON to a specific path
forticheck analyze -c fw.conf -o ./reports/audit_results.html -f both

# Verbose logging for debugging
forticheck analyze -c fw.conf -v

# Custom zone trust levels (improves risk scoring)
forticheck analyze -c fw.conf --zones-trust trust_levels.yaml

# Custom security rules
forticheck analyze -c fw.conf --rules custom_rules.yaml

# Only medium-and-above findings in the report
forticheck analyze -c fw.conf --min-severity medium

# Bidirectional analysis for selected hosts, optionally limited to those rules
forticheck analyze -c fw.conf --targets targets.example.txt
forticheck analyze -c fw.conf --targets targets.example.txt --only-target

# Exclude accepted risks and write a remediation script
forticheck analyze -c fw.conf --exceptions accepted_risks.example.yaml --remediation

# Score one VDOM in a multi-VDOM backup
forticheck analyze -c multi-vdom.conf --vdom branch
```

### Explore findings

In **Findings by Category**, bar length shows the finding count and colors show severity. Select a category or severity card, then narrow the list by ID, policy, zone or text. **Reset** clears browser filters. Printing preserves the current selection in the findings list.

`--min-severity` limits exported findings. Device and CIS scores and executive metrics still cover the full assessment. In JSON, `finding_summary.unfiltered_counts` covers all findings while `severity_counts` and `categories` describe the export.

### Config diff

Compare two configuration files (policy add/remove/change):

```bash
forticheck diff --before old.conf --after new.conf -o forticheck_diff.json
```

`diff` matches policies by VDOM and policy ID. It also tracks names, comments, schedules, address negation, profile assignments and resolved address or service contents. `relative_position` is the one-based rank among policies present in both files, so inserting a policy alone does not mark later policies as changed. A policy can change because an object kept the same name but resolved to a different network or port.

### Custom Zone Trust (`trust_levels.yaml`)

Define the trust level (0-100) for your zones to improve analysis accuracy. You can use either a simple `zone_name: value` format or an object with `trust_level`:

```yaml
zones:
  internet: 0
  dmz: 30
  guest: 10
  lan: 90
  servers: 100
  # Alternative format: zone_name: { trust_level: 50 }
```

If the file is missing or invalid, FortiCheck uses built-in default trust levels and continues the analysis.

### Custom Rules (`custom_rules.yaml`)

Optional. Define your own checks (e.g. forbid RDP between zones, require security profiles):

```yaml
rules:
  - id: R1
    type: forbid_service
    zones: [dmz, lan]
    service: RDP
    severity: high
  - id: R2
    type: require_security_profile
    zones: [wan, lan]
    severity: medium
```

## Report Sample

The HTML report provides:
- **Executive Dashboard:** Risk score, critical finding count, and compliance summary.
- **Attack Path Visualization:** Visual representation of how an attacker could move laterally.
- **Detailed Findings:** Actionable remediation steps for every issue.
- **VPN & User Audit:** Dedicated sections for remote access security.

The light theme, charts and navigation work offline in a single HTML file. Select a segment of the donut chart to view its findings. **Print report** opens the browser’s print and PDF options. The downloaded PDF is printed from that same HTML report, including the same sections, findings, and technical details.

![FortiCheck Report Overview](img/sample.png)

| Filtered findings | Zone Exposure Matrix | CIS Benchmark |
|-----------------------------------|----------------------|---------------|
| ![Sample Report](img/sample2.png) | ![Zone Heatmap](img/zone.png) | ![CIS Compliance](img/cis.png) |

![Network Interfaces](img/interface.png)

## Architecture

FortiCheck processes configurations in 8 layers:
1.  **Parsing:** Converts raw config to AST.
2.  **Normalization:** Builds a vendor-neutral canonical model.
3.  **Topology:** Maps interfaces, routes, and zones into a network graph.
4.  **Logic:** Mathematical analysis of policy sets (intersection/subset).
5.  **Exposure:** Zone-to-zone reachability analysis.
6.  **Simulation:** BFS/DFS based attack path discovery.
7.  **Scoring:** Multi-factor risk calculation.
8.  **Reporting:** Jinja2-based HTML generation.

## Development

```bash
make install-dev    # Install with dev dependencies
make test           # Run tests
make lint           # Run ruff
make typecheck      # Run mypy
make clean          # Remove build artifacts, caches (.pytest_cache, .ruff_cache, etc.)
```

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request on [GitHub](https://github.com/cumakurt/forticheck).

## Developer

- **Name:** Cuma KURT
- **Email:** [cumakurt@gmail.com](mailto:cumakurt@gmail.com)
- **LinkedIn:** [linkedin.com/in/cuma-kurt-34414917](https://www.linkedin.com/in/cuma-kurt-34414917/)

## License

This project is licensed under the GNU General Public License v3.0 (GPL-3.0-or-later). See [LICENSE](LICENSE) for details.
