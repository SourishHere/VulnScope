"""VulnScope - CLI entry point for sample data and authorised Nmap scans."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from scanner.nmap_scanner import (
    DEFAULT_TIMEOUT,
    NmapError,
    parse_nmap_xml,
    scan_target,
)

SAMPLE_SERVICES_PATH = Path(__file__).resolve().parent / "sample_data" / "sample_services.json"


def _load_sample_services(path: Path = SAMPLE_SERVICES_PATH) -> list[Service]:
    with open(path, encoding="utf-8") as fh:
        raw_services = json.load(fh)
    return [s if isinstance(s, Service) else Service(**s) for s in raw_services]


def _load_xml_services(xml_path: Path) -> list[Service]:
    xml_data = xml_path.read_text(encoding="utf-8")
    return parse_nmap_xml(xml_data)


def _format_service_line(svc: Service) -> str:
    host = svc.raw.get("host") if isinstance(svc.raw, dict) else None
    proto = svc.raw.get("protocol", "tcp") if isinstance(svc.raw, dict) else "tcp"
    endpoint = f"{host}:{svc.port}/{proto}" if host else f"port {svc.port}/{proto}"
    name = svc.name or "unknown"
    details = " ".join(part for part in (svc.product, svc.version, svc.extrainfo) if part)
    suffix = f" ({details})" if details else ""
    return f"  - {endpoint} [{svc.state}] {name}{suffix}"


def _print_assessment(target_label: str, services: list[Service], engine: AssessmentEngine) -> None:
    findings = engine.assess(services)
    counts = engine.summary(findings)

    print("\n===== VULNSCOPE ASSESSMENT =====")
    print(f"Target: {target_label}")

    print(f"\nDiscovered services ({len(services)}):")
    if not services:
        print("  (none)")
    else:
        for svc in services:
            print(_format_service_line(svc))

    print("\nFindings:")
    if not findings:
        print("  (no findings)")
    else:
        for f in findings:
            print(f"\n[{f.severity}] {f.title} (rule {f.rule_id})")
            print(f"  Confidence : {f.confidence}")
            print(f"  Port       : {f.port}")
            print(f"  Evidence   : {f.evidence}")
            if f.needs_manual_verification:
                print("  Note       : requires manual verification")
            print(f"  Fix        : {f.recommendation}")

    print(
        f"\nSummary: {counts['Critical']} Critical, {counts['High']} High, "
        f"{counts['Medium']} Medium, {counts['Low']} Low, {counts['Info']} Info"
    )
    print(f"Total findings: {len(findings)}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="VulnScope - Authorised Vulnerability Assessment Engine"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--sample",
        action="store_true",
        help="Run assessment using simulated sample data (no Nmap required).",
    )
    mode.add_argument(
        "--xml",
        type=str,
        metavar="FILE",
        help="Run assessment using a saved Nmap XML file (no Nmap required).",
    )
    mode.add_argument(
        "--target",
        type=str,
        help="Authorised target IP or hostname to scan with Nmap (-sV).",
    )
    parser.add_argument(
        "--authorized",
        "--authorised",
        action="store_true",
        dest="authorized",
        help="Explicitly confirm authorisation to scan the supplied --target.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT,
        help=f"Nmap scan timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    engine = AssessmentEngine()

    if args.xml is not None:
        xml_path = Path(args.xml)
        try:
            services = _load_xml_services(xml_path)
        except OSError as exc:
            print(f"Error reading XML file '{xml_path}': {exc}", file=sys.stderr)
            return 1
        except (UnicodeDecodeError, NmapError) as exc:
            print(f"Error parsing Nmap XML '{xml_path}': {exc}", file=sys.stderr)
            return 1
        _print_assessment(str(xml_path), services, engine)
        return 0

    if args.target is not None:
        if not args.authorized:
            print(
                "Error: live scanning requires explicit --authorized confirmation. "
                "Only scan systems you own or have written permission to assess.",
                file=sys.stderr,
            )
            return 1
        target_label = args.target.strip()
        try:
            services = scan_target(args.target, timeout=args.timeout)
        except NmapError as exc:
            print(f"Scan error for target '{target_label}': {exc}", file=sys.stderr)
            return 1
        _print_assessment(target_label, services, engine)
        return 0

    services = _load_sample_services()
    _print_assessment(str(SAMPLE_SERVICES_PATH), services, engine)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
