"""Accepted risks: findings the owner has decided to keep, with a written reason.

The file is TOML, read with the standard library (tomllib, Python 3.11+).
"""
import fnmatch
import tomllib
from dataclasses import dataclass
from datetime import date


@dataclass
class AcceptedRisk:
    check_id: str
    resource: str          # exact name, or a pattern such as "cspm-test-*"
    reason: str
    expires: date | None = None

    def matches(self, finding):
        return self.check_id == finding.check_id and fnmatch.fnmatchcase(
            finding.resource, self.resource
        )

    def is_expired(self, today):
        return self.expires is not None and today > self.expires


@dataclass
class Result:
    active: list    # findings that still need attention
    accepted: list  # (finding, risk) pairs that were suppressed
    expired: list   # risks that matched a finding but are past their date
    unused: list    # risks that matched nothing (probably stale)


def load_accepted(path):
    with open(path, "rb") as fh:
        data = tomllib.load(fh)

    risks = []
    for number, entry in enumerate(data.get("accepted", []), start=1):
        label = f"entry #{number}"
        for key in ("check_id", "resource", "reason"):
            value = entry.get(key)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{label}: '{key}' is required and must be non-empty text")

        expires = entry.get("expires")
        # In TOML an unquoted 2027-06-30 is a date. A quoted one is text and is rejected.
        if expires is not None and type(expires) is not date:
            raise ValueError(f"{label}: 'expires' must be a date like 2027-06-30 (no quotes)")

        risks.append(
            AcceptedRisk(entry["check_id"], entry["resource"], entry["reason"], expires)
        )
    return risks


def apply_accepted(findings, risks, today=None):
    today = today or date.today()
    active, accepted, expired = [], [], []
    matched = set()

    for finding in findings:
        suppressed_by = None
        for index, risk in enumerate(risks):
            if not risk.matches(finding):
                continue
            matched.add(index)
            if risk.is_expired(today):
                if risk not in expired:
                    expired.append(risk)
                continue  # an expired entry no longer hides anything
            suppressed_by = risk
            break

        if suppressed_by:
            accepted.append((finding, suppressed_by))
        else:
            active.append(finding)

    unused = [r for i, r in enumerate(risks) if i not in matched]
    return Result(active, accepted, expired, unused)
