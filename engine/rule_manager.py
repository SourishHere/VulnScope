"""Rule registry. Every rule is a function: (service, context) -> list[Finding]."""

from engine.models import Finding


class RuleManager:
    def __init__(self):
        self._rules = []  # list of (rule_id, function)

    def register(self, rule_id):
        """Decorator: @rule_manager.register("NET-TELNET-001")"""
        def wrapper(fn):
            fn.rule_id = rule_id
            self._rules.append((rule_id, fn))
            return fn
        return wrapper

    def evaluate(self, services, context=None):
        """Run every rule against every service. A service may trigger many rules,
        and one rule may fire on many services."""
        findings = []
        context = context or {}
        for rule_id, fn in self._rules:
            for service in services:
                try:
                    for finding in fn(service, context) or []:
                        finding.rule_id = finding.rule_id or rule_id
                        findings.append(finding)
                except Exception as exc:  # a broken rule must not kill the scan
                    print(f"[rule {rule_id}] error on port {service.port}: {exc}")
        findings.sort(key=lambda f: SEVERITY_KEY(f.severity), reverse=True)
        return findings


def SEVERITY_KEY(severity):
    from engine.models import SEVERITY_ORDER
    return SEVERITY_ORDER.get(severity, -1)
