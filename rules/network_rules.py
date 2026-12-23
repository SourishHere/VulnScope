"""Network-level service exposure rules (Milestone 1+)."""

from engine.models import Finding, Service


def _is_open(svc: Service) -> bool:
    return bool(svc.state and svc.state.strip().lower() == "open")


def _service_host(svc: Service):
    return svc.raw.get("host") if isinstance(svc.raw, dict) else None


def register_network_rules(rm):
    @rm.register("NET-TELNET-001")
    def telnet_rule(svc: Service, ctx):
        if _is_open(svc) and (svc.name.lower() == "telnet" or svc.port == 23):
            return [Finding(
                title="Insecure Telnet Service Exposure",
                category="Network Security",
                severity="Medium",
                confidence="High",
                port=svc.port,
                evidence=f"Telnet detected on port {svc.port} (state: {svc.state})",
                description="Telnet transmits credentials and session data in "
                            "plaintext, allowing interception on the network path.",
                recommendation="Disable Telnet and use SSH instead.",
                cve=None,
                host=_service_host(svc),
                component=svc.product or "Telnet service",
                detected_product=svc.product or "Unknown",
                detected_version=svc.version,
                applicability_status="Confirmed",
            )]
        return []

    @rm.register("NET-FTP-001")
    def ftp_rule(svc: Service, ctx):
        if _is_open(svc) and (svc.name.lower() == "ftp" or svc.port == 21):
            return [Finding(
                title="FTP Service Exposure",
                category="Network Security",
                severity="Medium",
                confidence="Medium",
                port=svc.port,
                evidence=f"FTP detected on port {svc.port} "
                         f"(version: {svc.version or 'unknown'})",
                description="Plaintext FTP may expose credentials and data in "
                            "transit. Anonymous access was not yet verified.",
                recommendation="Verify encryption and authentication settings. "
                               "Prefer SFTP or properly configured FTPS.",
                needs_manual_verification=True,
                host=_service_host(svc),
                component=svc.product or "FTP service",
                detected_product=svc.product or "Unknown",
                detected_version=svc.version,
                applicability_status="Needs Verification",
            )]
        return []

    @rm.register("NET-SSH-INFO")
    def ssh_info_rule(svc: Service, ctx):
        # Normal service exposure is NOT a vulnerability - record it as Info.
        if _is_open(svc) and (svc.name.lower() == "ssh" or svc.port == 22):
            return [Finding(
                title="SSH Service Detected",
                category="Service Inventory",
                severity="Info",
                confidence="High",
                port=svc.port,
                evidence=f"SSH detected on port {svc.port}",
                description="SSH is a normal administrative service; exposure "
                            "itself is not a vulnerability. Version-specific "
                            "checks come in the CVE-matching milestone.",
                recommendation="None required for exposure; keep version patched.",
                host=_service_host(svc),
                component=svc.product or "SSH service",
                detected_product=svc.product or "Unknown",
                detected_version=svc.version,
                applicability_status="Confirmed",
            )]
        return []
