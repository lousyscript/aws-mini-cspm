import argparse
import json
from collections import Counter
from datetime import datetime, timezone

import boto3

from cspm.scanner import run_all

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def main():
    parser = argparse.ArgumentParser(description="Mini CSPM: read-only AWS misconfiguration scanner")
    parser.add_argument("--profile", help="AWS CLI profile to use (e.g. cspm-scanner)")
    parser.add_argument("--region", default="eu-north-1")
    parser.add_argument("--output", default="report.json")
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    findings = run_all(session)

    report = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "region": args.region,
        "total_findings": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print(f"Scan finished: {len(findings)} finding(s). Report written to {args.output}")
    counts = Counter(f.severity for f in findings)
    for sev in SEVERITY_ORDER:
        if counts[sev]:
            print(f"  {sev}: {counts[sev]}")
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.index(x.severity)):
        print(f"[{f.severity}] {f.check_id} {f.resource}: {f.title}")


if __name__ == "__main__":
    main()
