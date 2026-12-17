"""VulnScope - CLI entry point for sample data and authorised Nmap scans."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from intel.cve_matcher import CVEMatcher
from intel.nvd_client import NVDClient, NVDError, load_cve_catalog
from scanner.nmap_scanner import (
    DEFAULT_TIMEOUT,
    NmapError,
    parse_nmap_xml,
    scan_target,
)

SAMPLE_SERVICES_PATH = Path(__file__).resolve().parent / "sample_data" / "sample_services.json"
DEFAULT_NVD_CACHE_PATH = Path(__file__).resolve().parent / ".vulnscope_nvd_cache.json"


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


def _write_json_report(
    output_path: Path,
    target_label: str,
    services: list[Service],
    findings: list,
    severity_counts: dict,
    risk_meta: dict,
) -> None:
    payload = {
        "target": target_label,
        "services": [
            {
                "name": s.name,
                "port": s.port,
                "state": s.state,
                "product": s.product,
                "version": s.version,
                "extrainfo": s.extrainfo,
                "host": s.raw.get("host") if isinstance(s.raw, dict) else None,
                "protocol": s.raw.get("protocol") if isinstance(s.raw, dict) else None,
                "cpes": s.cpes,
                "normalized_cpes": s.normalized_cpes,
            }
            for s in services
        ],
        "summary": {
            "severity_counts": severity_counts,
            "risk": risk_meta,
            "total_findings": len(findings),
        },
        "findings": [f.to_dict() for f in findings],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _print_assessment(
    target_label: str,
    services: list[Service],
    engine: AssessmentEngine,
    context: Optional[dict] = None,
    top: Optional[int] = None,
    json_out: Optional[str] = None,
) -> None:
    ctx = context if context is not None else {}
    findings = engine.assess(services, context=ctx)
    counts = engine.summary(findings)
    risk_meta = engine.risk_summary(findings)

    displayed = findings[:top] if (top is not None and top >= 0) else findings

    print("\n===== VULNSCOPE ASSESSMENT =====")
    print(f"Target: {target_label}")
    print(
        f"Overall Risk: {risk_meta['overall_risk']} "
        f"(highest score: {risk_meta['highest_score']}/100)"
    )

    print(f"\nDiscovered services ({len(services)}):")
    if not services:
        print("  (none)")
    else:
        for svc in services:
            print(_format_service_line(svc))

    heading = "\nFindings:"
    if top is not None and len(findings) > len(displayed):
        heading = f"\nFindings (showing top {len(displayed)} of {len(findings)} by risk score):"
    print(heading)

    if not displayed:
        print("  (no findings)")
    else:
        for f in displayed:
            print(f"\n[{f.severity}] {f.title} (rule {f.rule_id})")
            if f.host:
                print(f"  Host       : {f.host}")
            if f.risk_score is not None and f.priority:
                print(f"  Risk       : {f.risk_score}/100 [{f.priority}]")
            print(f"  Confidence : {f.confidence}")
            print(f"  Port       : {f.port}")
            if f.cve:
                print(f"  CVE        : {f.cve}")
            if f.cvss_score is not None:
                print(f"  CVSS       : {f.cvss_score}")
            print(f"  Evidence   : {f.evidence}")
            if f.needs_manual_verification:
                print("  Note       : requires manual verification")
            print(f"  Fix        : {f.recommendation}")

    print(
        f"\nSummary: {counts['Critical']} Critical, {counts['High']} High, "
        f"{counts['Medium']} Medium, {counts['Low']} Low, {counts['Info']} Info"
    )
    print(
        "Actionability: "
        f"{risk_meta['confirmed_actionable']} confirmed actionable, "
        f"{risk_meta['needs_verification']} requiring verification, "
        f"{risk_meta['informational']} informational"
    )
    print(f"Total findings: {len(findings)}")

    if json_out:
        _write_json_report(
            Path(json_out),
            target_label,
            services,
            findings,
            counts,
            risk_meta,
        )
        print(f"Saved JSON report to: {json_out}")

    for err in ctx.get("nvd_errors", []):
        print(f"Warning (NVD lookup): {err}", file=sys.stderr)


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
    parser.add_argument(
        "--cve-db",
        type=str,
        metavar="FILE",
        help="Optional local NVD/CVE JSON file for offline CPE-based CVE matching.",
    )
    parser.add_argument(
        "--nvd-lookup",
        action="store_true",
        help="Query the NVD API 2.0 for discovered CPEs (caches results locally).",
    )
    parser.add_argument(
        "--nvd-cache",
        type=str,
        default=str(DEFAULT_NVD_CACHE_PATH),
        metavar="FILE",
        help="Local cache file used with --nvd-lookup.",
    )
    parser.add_argument(
        "--exposure",
        choices=("auto", "local", "network"),
        default="auto",
        help="Target exposure context for risk scoring (default: auto).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=None,
        metavar="N",
        help="Show only the top N findings ranked by risk score.",
    )
    parser.add_argument(
        "--json-out",
        type=str,
        default=None,
        metavar="FILE",
        help="Write the full prioritised assessment report to a JSON file.",
    )
    return parser


def _build_assessment_context(args: argparse.Namespace) -> dict:
    ctx: dict = {}
    if args.exposure in ("local", "network"):
        ctx["exposure"] = args.exposure
    if not args.cve_db and not args.nvd_lookup:
        return ctx

    records = load_cve_catalog(args.cve_db) if args.cve_db else []
    nvd_client = NVDClient(cache_path=args.nvd_cache) if args.nvd_lookup else None
    ctx["cve_matcher"] = CVEMatcher(records=records, nvd_client=nvd_client)
    return ctx


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.top is not None and args.top < 0:
        print("Error: --top must be 0 or greater.", file=sys.stderr)
        return 1

    try:
        context = _build_assessment_context(args)
    except NVDError as exc:
        print(f"CVE intelligence error: {exc}", file=sys.stderr)
        return 1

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
        _print_assessment(
            str(xml_path),
            services,
            engine,
            context=context,
            top=args.top,
            json_out=args.json_out,
        )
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
        _print_assessment(
            target_label,
            services,
            engine,
            context=context,
            top=args.top,
            json_out=args.json_out,
        )
        return 0

    services = _load_sample_services()
    _print_assessment(
        str(SAMPLE_SERVICES_PATH),
        services,
        engine,
        context=context,
        top=args.top,
        json_out=args.json_out,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
