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

---

## Project Structure

```text
VulnScope/
├── main.py
├── engine/
│   ├── __init__.py
│   ├── models.py
│   ├── rule_manager.py
│   └── assessment_engine.py
├── rules/
│   ├── __init__.py
│   └── network_rules.py
├── scanner/
│   ├── __init__.py
│   ├── nmap_scanner.py
│   └── cpe.py
├── sample_data/
│   ├── sample_services.json
│   └── sample_nmap.xml
└── tests/
    ├── __init__.py
    ├── test_cli.py
    ├── test_network_rules.py
    ├── test_nmap_parser.py
    └── test_nmap_scanner.py
```

---

## CPE Handling (M3.1)

Nmap may emit CPE 2.2 URI identifiers such as `cpe:/a:openbsd:openssh:4.7p1`. VulnScope preserves the original value and converts supported identifiers literally to CPE 2.3 formatted strings. It does not infer a separate update value from a version suffix. Malformed or unsupported CPEs are retained as source evidence but are not normalized; services without CPEs remain in the assessment with empty CPE lists. CVE matching is not part of M3.1.

---

## Installation & Dependencies

- **Python:** 3.9+ (all core modules, XML parsing, CLI, and `unittest` tests use the Python standard library only).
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

### 3. Live Nmap Scan (Requires Nmap & Explicit Authorisation)

Runs `nmap -sV -oX - <target>` (with `-6` added automatically for IPv6 addresses) and feeds discovered open services into the engine:

```bash
python3 main.py --target 127.0.0.1 --authorized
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
