"""Core data structures for VulnScope findings and discovered services."""

from dataclasses import dataclass, field, asdict
from typing import Optional


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
CONFIDENCE_ORDER = {"High": 2, "Medium": 1, "Low": 0}

APPLICABILITY_STATUSES = (
    "Confirmed",
    "Potential",
    "Needs Verification",
    "Not Applicable",
    "Unverified",
    "Unsupported",
)


@dataclass
class SoftwareComponent:
    """Identified software component associated with a discovered service."""

    role: str                    # application / runtime / os / unknown
    name: str
    vendor: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    cpe: Optional[str] = None
    identification_status: str = "Identified"  # Identified / Partial / Unknown
    source: str = "scanner"                    # scanner / manual

    def to_dict(self):
        return asdict(self)


@dataclass
class Finding:
    title: str
    category: str
    severity: str            # Critical / High / Medium / Low / Info
    confidence: str          # High / Medium / Low
    port: Optional[int]
    evidence: str
    description: str
    recommendation: str
    cve: Optional[str] = None
    rule_id: str = ""
    needs_manual_verification: bool = False
    host: Optional[str] = None
    cvss_score: Optional[float] = None
    risk_score: Optional[float] = None
    priority: Optional[str] = None
    risk_factors: dict = field(default_factory=dict)
    component: Optional[str] = None
    detected_product: Optional[str] = None
    detected_version: Optional[str] = None
    matched_cpe: Optional[str] = None
    applicability_status: str = "Confirmed"
    cvss_severity: Optional[str] = None
    risk_level: Optional[str] = None
    evidence_details: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)


@dataclass
class Service:
    """Normalised service record produced by the data collection layer."""
    name: str
    port: int
    state: str = "open"
    version: Optional[str] = None
    product: Optional[str] = None
    extrainfo: Optional[str] = None
    raw: dict = field(default_factory=dict)
    cpes: list[str] = field(default_factory=list)
    normalized_cpes: list[str] = field(default_factory=list)
    components: list[SoftwareComponent] = field(default_factory=list)
    product_identification: str = "Identified"
