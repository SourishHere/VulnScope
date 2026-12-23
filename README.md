# VulnScope

**Automated Vulnerability Assessment and Risk Analysis Platform**

VulnScope is a modular Python security assessment platform that converts discovered network service data into structured, evidence-based findings. Rather than acting as a thin wrapper around raw scanner output, VulnScope separates target scanning, XML parsing, rule registration, and risk assessment into independent components.

---

## Architecture

```text
Authorised Target / Saved Input
        │
        ▼
  Nmap Scanner (scanner/nmap_scanner.py)
        │  nmap -sV -oX - <target>
        ▼
   XML Parser  (parse_nmap_xml)
        │  open ports only
        ▼
 Service Objects (engine/models.py)
        │
        ▼
Assessment Engine (engine/assessment_engine.py)
        │
        ▼
 Rule Manager & Rules (engine/rule_manager.py, rules/)
        │
        ▼
    Findings & Summary
```

### Current Milestones

- **Milestone 1 (Implemented):** Core `Service` and `Finding` models, decorator-based `RuleManager`, scanner-independent `AssessmentEngine`, and initial network exposure rules (`NET-TELNET-001`, `NET-FTP-001`, `NET-SSH-INFO`) with open-state verification.
- **Milestone 2 (Implemented):** Nmap `-sV` subprocess integration, standard-library XML parser (`xml.etree.ElementTree`), target validation, CLI modes (`--sample`, `--xml`, `--target`), and offline fixture/mock test suites.
- **Milestone 3.1 (Implemented):** Preserve original CPE identifiers from Nmap XML, safely convert supported CPE 2.2 URI bindings to CPE 2.3 formatted strings, and retain services with missing or unsupported CPE data. Conversion is literal; version strings such as `4.7p1` are not split or reinterpreted.
- **Milestone 3.2 (Implemented):** CPE- and version-range CVE intelligence (`intel/nvd_client.py`, `intel/cve_matcher.py`, `rules/cve_rules.py`) supporting offline NVD JSON catalogs (`--cve-db`) and opt-in cached NVD API 2.0 lookups (`--nvd-lookup`), with CVSS scoring, host attribution on findings, and explicit manual verification flags for banner/backport uncertainty.
- **Milestone 4 (Implemented):** Deterministic risk analysis and prioritisation (`risk/risk_analyzer.py`) scoring findings (`0–100`) using CVSS/severity, confidence, manual verification status, host exposure (`local` vs `network`), and evidence quality, plus `--top`, `--exposure`, and `--json-out` CLI options.
- **Milestone 5 (Implemented):** Opt-in HTTP security header inspection (`scanner/http_inspector.py`, `rules/http_rules.py`, `--check-http`) detecting missing browser hardening headers and technology header disclosure.
- **Milestone 6 (Implemented):** SQLite assessment history (`storage/db.py`) persisting scan sessions, discovered services, and prioritised findings (`--save`, `--db`, `--history`, `--show-assessment`).
- **Milestone 7 (Implemented):** Flask web dashboard and JSON API (`dashboard/app.py`, `--serve`) for browsing historical assessments, filtering findings, and exporting reports.
- **Milestone 8 (Implemented):** Structured CSV, print-ready HTML, Markdown, and JSON report generation (`reports/report_generator.py`, `--csv-out`, `--html-out`, `--md-out`, `--json-out`).

---

## Project Structure

```text
VulnScope/
├── main.py
├── requirements.txt
├── engine/
│   ├── __init__.py
│   ├── models.py
│   ├── rule_manager.py
│   └── assessment_engine.py
├── rules/
│   ├── __init__.py
│   ├── cve_rules.py
│   ├── http_rules.py
│   └── network_rules.py
├── intel/
│   ├── __init__.py
│   ├── cve_matcher.py
│   └── nvd_client.py
├── risk/
│   ├── __init__.py
│   └── risk_analyzer.py
├── storage/
│   ├── __init__.py
│   └── db.py
├── reports/
│   ├── __init__.py
│   └── report_generator.py
├── dashboard/
│   ├── __init__.py
│   ├── app.py
│   ├── static/style.css
│   └── templates/
├── scanner/
│   ├── __init__.py
│   ├── component_extractor.py
│   ├── cpe.py
│   ├── http_inspector.py
│   └── nmap_scanner.py
├── sample_data/
│   ├── sample_cves.json
│   ├── sample_services.json
│   └── sample_nmap.xml
└── tests/
    ├── __init__.py
    ├── test_cli.py
    ├── test_cpe.py
    ├── test_cve_matcher.py
    ├── test_dashboard.py
    ├── test_http_rules.py
    ├── test_network_rules.py
    ├── test_nmap_parser.py
    ├── test_nmap_scanner.py
    ├── test_reports.py
    ├── test_risk_analyzer.py
    └── test_storage.py
```

---

## CPE, Component Attribution & CVE Matching

- **Component separation (`scanner/component_extractor.py`):** Application software (e.g., `Werkzeug httpd 3.1.9`) is kept separate from runtime components (e.g., `Python 3.9.6`) and unidentified services (`RTSP`, product `Unknown`). Runtime CPEs are attributed strictly to the runtime component rather than the application, and missing product/version data never fabricates a CPE.
- **Full NVD criteria & configuration evaluation (`intel/cve_matcher.py`):** Evaluates all 11 CPE 2.3 attributes, `versionStart*`/`versionEnd*` bounds, `AND`/`OR` configuration logic, `negate` criteria, and platform conditions.
- **Applicability statuses:** Distinguishes `Confirmed`, `Potential`, `Needs Verification`, `Not Applicable`, `Unverified`, and `Unsupported` separately from NVD CVSS severity and VulnScope's calculated risk score (`0–100`). Wildcard CPEs or incomplete version matches are never marked `Confirmed`.

---

## Installation & Dependencies

- **Python:** 3.9+ (the core engine, scanner, NVD client, risk analyzer, SQLite storage, CSV/HTML/Markdown reports, and `unittest` tests use the Python standard library only).
- **Dashboard & optional test runner:** `pip install -r requirements.txt` (installs `flask` for `--serve` and `pytest`).
- **Nmap (optional, required only for `--target` live scans):**
  - macOS: `brew install nmap`
  - Debian / Ubuntu / Codespaces: `sudo apt-get update && sudo apt-get install -y nmap`
- **pytest (optional test runner):** `pip install pytest`

---

## Usage

### 1. Sample Assessment (No Nmap Required)

Runs the assessment engine against `sample_data/sample_services.json`:

```bash
python3 main.py --sample
```

### 2. Saved Nmap XML Assessment (No Nmap Required)

Demonstrates the full XML parser → `Service` → `AssessmentEngine` pipeline on a saved Nmap `-oX` file:

```bash
python3 main.py --xml sample_data/sample_nmap.xml
```

With offline CVE matching using the verified NVD sample catalog:

```bash
python3 main.py --xml sample_data/sample_nmap.xml --cve-db sample_data/sample_cves.json
```

### 3. Live Nmap Scan (Requires Nmap & Explicit Authorisation)

Runs `nmap -sV -oX - <target>` (with `-6` added automatically for IPv6 addresses) and feeds discovered open services into the engine:

```bash
python3 main.py --target 127.0.0.1 --authorized
```

Optional live NVD API 2.0 lookup (cached locally in `.vulnscope_nvd_cache.json`; set `NVD_API_KEY` if you have an NVD API key):

```bash
python3 main.py --target 127.0.0.1 --authorized --nvd-lookup
```

Show only the top `N` findings ranked by risk score and export reports (JSON, CSV, HTML, Markdown):

```bash
python3 main.py --xml sample_data/sample_nmap.xml --cve-db sample_data/sample_cves.json --top 5 --json-out report.json --csv-out report.csv --html-out report.html --md-out report.md
```

### 4. SQLite Persistence & Flask Web Dashboard

Save an assessment to SQLite (`vulnscope.db` by default) and inspect history:

```bash
python3 main.py --xml sample_data/sample_nmap.xml --cve-db sample_data/sample_cves.json --save
python3 main.py --history
python3 main.py --show-assessment 1
```

Start the Flask web dashboard (requires `pip install -r requirements.txt`):

```bash
python3 main.py --serve --port 5000
```

Optional timeout override (default is `120` seconds):

```bash
python3 main.py --target 127.0.0.1 --authorized --timeout 60
```

---

## Authorisation & Safety Restrictions

- **Authorised targets only:** Only scan your own machine (`127.0.0.1`), isolated lab VMs, or networks for which you have explicit written permission. Live scanning requires passing `--authorized` (or `--authorised`).
- **Target validation:** Inputs starting with `-`, whitespace, CIDR ranges, or shell metacharacters are rejected to prevent Nmap option injection or unintended scope expansion.
- **Safe execution:** Nmap is invoked via `subprocess.run(..., shell=False)` with `-sV` only — no stealth/evasion flags and no exploit scripts.
- **Explicit errors:** Missing Nmap, timeouts, non-zero exit codes, and malformed XML fail with a non-zero exit status and never report as a clean zero-finding scan.

---

## Running Tests

Using the Python standard library (`unittest`):

```bash
python3 -m unittest discover -s tests -v
```

Using `pytest` (if installed):

```bash
python3 -m pytest tests/ -v
```
