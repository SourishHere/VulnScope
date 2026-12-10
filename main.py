"""VulnScope - Milestone 1: custom assessment engine with simulated input."""

import json
from engine.assessment_engine import AssessmentEngine


def main():
    with open("sample_data/sample_services.json") as fh:
        services = json.load(fh)

    engine = AssessmentEngine()
    findings = engine.assess(services)
    counts = engine.summary(findings)

    print("\n===== VULNSCOPE ASSESSMENT =====")
    for f in findings:
        print(f"\n[{f.severity}] {f.title} (rule {f.rule_id})")
        print(f"  Confidence : {f.confidence}")
        print(f"  Port       : {f.port}")
        print(f"  Evidence   : {f.evidence}")
        if f.needs_manual_verification:
            print("  Note       : requires manual verification")
        print(f"  Fix        : {f.recommendation}")

    print(f"\nSummary: {counts['Critical']} Critical, {counts['High']} High, "
          f"{counts['Medium']} Medium, {counts['Low']} Low, {counts['Info']} Info")
    print(f"Total findings: {len(findings)}")


if __name__ == "__main__":
    main()
