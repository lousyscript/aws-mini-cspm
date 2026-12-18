from dataclasses import dataclass, asdict

# From most to least serious. Used for sorting and for --fail-on.
SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


@dataclass
class Finding:
    """One problem found by a check."""

    check_id: str      # e.g. "S3-001"
    title: str         # short name of the problem
    severity: str      # LOW, MEDIUM, HIGH or CRITICAL
    resource: str      # what is affected, e.g. a bucket name
    detail: str        # what exactly was found
    remediation: str   # how to fix it

    def to_dict(self):
        return asdict(self)
