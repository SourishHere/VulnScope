"""Assessment engine - independent of Flask, CLI, or any scanner."""

from engine.rule_manager import RuleManager
from engine.models import Service
from risk.risk_analyzer import RiskAnalyzer
from rules.cve_rules import register_cve_rules
from rules.http_rules import register_http_rules
from rules.network_rules import register_network_rules


class AssessmentEngine:
    def __init__(self, rule_manager=None, risk_analyzer=None):
        self.rm = rule_manager or RuleManager()
        self.risk_analyzer = risk_analyzer or RiskAnalyzer()
        register_network_rules(self.rm)
        register_http_rules(self.rm)
        register_cve_rules(self.rm)

    def assess(self, raw_services, context=None):
        services = [
            s if isinstance(s, Service) else Service(**s) for s in raw_services
        ]
        findings = self.rm.evaluate(services, context)
        exposure = context.get("exposure") if isinstance(context, dict) else None
        return self.risk_analyzer.prioritize(findings, exposure=exposure)

    def summary(self, findings):
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def risk_summary(self, findings):
        return self.risk_analyzer.summarize(findings)
