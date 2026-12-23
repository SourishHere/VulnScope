"""VulnScope - CLI entry point for sample data and authorised Nmap scans."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from dashboard.app import run_dashboard
from engine.assessment_engine import AssessmentEngine
from engine.models import Service
from intel.cve_matcher import CVEMatcher
from intel.nvd_client import NVDClient, NVDError, load_cve_catalog
from reports.report_generator import (
    build_json_report_payload,
    write_csv_report,
    write_html_report,
    write_markdown_report,
)
from scanner.http_inspector import inspect_http_service
from scanner.nmap_scanner import (
    DEFAULT_TIMEOUT,
    NmapError,
    parse_nmap_xml,
    scan_target,
)
from storage.db import DEFAULT_DB_PATH, AssessmentStore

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
    payload = build_json_report_payload(
        target_label,
        services,
        findings,
        severity_counts,
        risk_meta,
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _render_findings_and_reports(
    target_label: str,
    source_mode: str,
    services: list[Service],
    findings: list,
    counts: dict,
    risk_meta: dict,
    top: Optional[int] = None,
    json_out: Optional[str] = None,
    csv_out: Optional[str] = None,
    html_out: Optional[str] = None,
    md_out: Optional[str] = None,
    save_db: bool = False,
    db_path: str = str(DEFAULT_DB_PATH),
    assessment_id: Optional[int] = None,
) -> None:
    displayed = findings[:top] if (top is not None and top >= 0) else findings

    print("\n===== VULNSCOPE ASSESSMENT =====")
    if assessment_id is not None:
        print(f"Assessment ID: #{assessment_id}")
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
            if f.component:
                print(f"  Component  : {f.component}")
            print(f"  Status     : {f.applicability_status}")
            if f.risk_score is not None and f.priority:
                print(f"  Risk       : {f.risk_score}/100 [{f.priority}]")
            print(f"  Confidence : {f.confidence}")
            print(f"  Port       : {f.port}")
            if f.cve:
                print(f"  CVE        : {f.cve}")
            if f.cvss_score is not None:
                cvss_sev = f.cvss_severity or f.severity
                print(f"  CVSS       : {f.cvss_score} ({cvss_sev})")
            print(f"  Evidence   : {f.evidence}")
            if f.needs_manual_verification:
                print("  Note       : requires manual verification")
            print(f"  Fix        : {f.recommendation}")

    status_counts = risk_meta.get("status_counts", {})
    print(
        f"\nSummary: {counts['Critical']} Critical, {counts['High']} High, "
        f"{counts['Medium']} Medium, {counts['Low']} Low, {counts['Info']} Info"
    )
    print(
        "Applicability: "
        f"{status_counts.get('Confirmed', 0)} Confirmed, "
        f"{status_counts.get('Potential', 0)} Potential, "
        f"{status_counts.get('Needs Verification', 0)} Needs Verification, "
        f"{status_counts.get('Unverified', 0)} Unverified, "
        f"{status_counts.get('Unsupported', 0)} Unsupported"
    )
    print(
        "Actionability: "
        f"{risk_meta['confirmed_actionable']} confirmed actionable, "
        f"{risk_meta['needs_verification']} requiring verification, "
        f"{risk_meta['informational']} informational"
    )
    print(f"Total findings: {len(findings)}")

    if save_db:
        saved_id = AssessmentStore(db_path).save_assessment(
            target=target_label,
            source_mode=source_mode,
            services=services,
            findings=findings,
            severity_counts=counts,
            risk_summary=risk_meta,
        )
        print(f"Saved assessment #{saved_id} to database: {db_path}")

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
    if csv_out:
        write_csv_report(csv_out, target_label, findings)
        print(f"Saved CSV report to: {csv_out}")
    if html_out:
        write_html_report(html_out, target_label, services, findings, counts, risk_meta)
        print(f"Saved HTML report to: {html_out}")
    if md_out:
        write_markdown_report(md_out, target_label, services, findings, counts, risk_meta)
        print(f"Saved Markdown report to: {md_out}")


def _print_assessment(
    target_label: str,
    services: list[Service],
    engine: AssessmentEngine,
    context: Optional[dict] = None,
    source_mode: str = "sample",
    top: Optional[int] = None,
    json_out: Optional[str] = None,
    csv_out: Optional[str] = None,
    html_out: Optional[str] = None,
    md_out: Optional[str] = None,
    save_db: bool = False,
    db_path: str = str(DEFAULT_DB_PATH),
) -> None:
    ctx = context if context is not None else {}
    findings = engine.assess(services, context=ctx)
    counts = engine.summary(findings)
    risk_meta = engine.risk_summary(findings)

    _render_findings_and_reports(
        target_label=target_label,
        source_mode=source_mode,
        services=services,
        findings=findings,
        counts=counts,
        risk_meta=risk_meta,
        top=top,
        json_out=json_out,
        csv_out=csv_out,
        html_out=html_out,
        md_out=md_out,
        save_db=save_db,
        db_path=db_path,
    )

    for err in ctx.get("nvd_errors", []):
        print(f"Warning (NVD lookup): {err}", file=sys.stderr)
    for err in ctx.get("http_errors", []):
        print(f"Warning (HTTP check): {err}", file=sys.stderr)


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
    mode.add_argument(
        "--history",
        action="store_true",
        help="List saved assessments from the SQLite database.",
    )
    mode.add_argument(
        "--show-assessment",
        type=int,
        metavar="ID",
        help="Display a saved assessment from the SQLite database.",
    )
    mode.add_argument(
        "--serve",
        action="store_true",
        help="Start the Flask web dashboard backed by --db.",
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
    parser.add_argument(
        "--csv-out",
        type=str,
        default=None,
        metavar="FILE",
        help="Write the assessment findings to a CSV report file.",
    )
    parser.add_argument(
        "--html-out",
        type=str,
        default=None,
        metavar="FILE",
        help="Write a print-ready HTML assessment report file.",
    )
    parser.add_argument(
        "--md-out",
        type=str,
        default=None,
        metavar="FILE",
        help="Write a Markdown assessment report file.",
    )
    parser.add_argument(
        "--check-http",
        action="store_true",
        help="Inspect HTTP response headers on discovered open HTTP/HTTPS services.",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="Save the assessment, services, and findings to SQLite (--db).",
    )
    parser.add_argument(
        "--db",
        type=str,
        default=str(DEFAULT_DB_PATH),
        metavar="FILE",
        help="SQLite database path for --save, --history, --show-assessment, and --serve.",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5000,
        help="Port for --serve Flask dashboard (default: 5000).",
    )
    return parser


def _build_assessment_context(args: argparse.Namespace) -> dict:
    ctx: dict = {}
    if args.exposure in ("local", "network"):
        ctx["exposure"] = args.exposure
    if args.check_http:
        ctx["http_inspector"] = inspect_http_service
    if not args.cve_db and not args.nvd_lookup:
        return ctx

    records = load_cve_catalog(args.cve_db) if args.cve_db else []
    nvd_client = NVDClient(cache_path=args.nvd_cache) if args.nvd_lookup else None
    ctx["cve_matcher"] = CVEMatcher(records=records, nvd_client=nvd_client)
    return ctx


def _print_history(db_path: str) -> int:
    rows = AssessmentStore(db_path).list_assessments()
    if not rows:
        print(f"No saved assessments in {db_path}.")
        return 0
    print(f"Saved assessments in {db_path}:")
    for item in rows:
        print(
            f"  #{item['id']} | {item['created_at']} | {item['source_mode']} | "
            f"{item['target']} | risk={item['overall_risk']} ({item['highest_score']}/100) | "
            f"services={item['total_services']} findings={item['total_findings']}"
        )
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.top is not None and args.top < 0:
        print("Error: --top must be 0 or greater.", file=sys.stderr)
        return 1

    if args.history:
        return _print_history(args.db)

    if args.show_assessment is not None:
        stored = AssessmentStore(args.db).get_assessment(args.show_assessment)
        if stored is None:
            print(f"Error: assessment #{args.show_assessment} not found in {args.db}.", file=sys.stderr)
            return 1
        _render_findings_and_reports(
            target_label=stored["target"],
            source_mode=stored["source_mode"],
            services=stored["services"],
            findings=stored["findings"],
            counts=stored["severity_counts"],
            risk_meta=stored["risk_summary"],
            top=args.top,
            json_out=args.json_out,
            csv_out=args.csv_out,
            html_out=args.html_out,
            md_out=args.md_out,
            assessment_id=stored["id"],
        )
        return 0

    if args.serve:
        try:
            run_dashboard(db_path=args.db, host="127.0.0.1", port=args.port)
        except RuntimeError as exc:
            print(f"Dashboard error: {exc}", file=sys.stderr)
            return 1
        return 0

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
            source_mode="xml",
            top=args.top,
            json_out=args.json_out,
            csv_out=args.csv_out,
            html_out=args.html_out,
            md_out=args.md_out,
            save_db=args.save,
            db_path=args.db,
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
            source_mode="nmap",
            top=args.top,
            json_out=args.json_out,
            csv_out=args.csv_out,
            html_out=args.html_out,
            md_out=args.md_out,
            save_db=args.save,
            db_path=args.db,
        )
        return 0

    services = _load_sample_services()
    _print_assessment(
        str(SAMPLE_SERVICES_PATH),
        services,
        engine,
        context=context,
        source_mode="sample",
        top=args.top,
        json_out=args.json_out,
        csv_out=args.csv_out,
        html_out=args.html_out,
        md_out=args.md_out,
        save_db=args.save,
        db_path=args.db,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
