import argparse
import json
import os
import sys
from collections import Counter
from datetime import datetime, timezone

import boto3

from cspm.accepted import apply_accepted, load_accepted
from cspm.models import SEVERITY_ORDER
from cspm.scanner import run_all

DEFAULT_ACCEPTED_FILE = "accepted-risks.toml"


def build_parser():
    parser = argparse.ArgumentParser(description="Mini CSPM: read-only AWS misconfiguration scanner")
    parser.add_argument("--profile", help="AWS CLI profile to use (e.g. cspm-scanner)")
    parser.add_argument("--region", default="eu-north-1")
    parser.add_argument("--output", default="report.json")
    parser.add_argument(
        "--accepted",
        help=f"TOML file of accepted risks (default: {DEFAULT_ACCEPTED_FILE} if it exists)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITY_ORDER,
        help="exit with code 1 if an active finding has this severity or higher",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    risks = []
    path = args.accepted
    if path is None and os.path.exists(DEFAULT_ACCEPTED_FILE):
        path = DEFAULT_ACCEPTED_FILE
    if path:
        try:
            risks = load_accepted(path)
        except (OSError, ValueError) as err:  # TOML syntax errors are ValueErrors too
            print(f"error: could not read accepted risks file {path}: {err}", file=sys.stderr)
            return 2

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    result = apply_accepted(run_all(session), risks)

    report = {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "region": args.region,
        "total_findings": len(result.active),
        "findings": [f.to_dict() for f in result.active],
        "accepted_risks": [
            {
                **finding.to_dict(),
                "reason": risk.reason,
                "expires": risk.expires.isoformat() if risk.expires else None,
            }
            for finding, risk in result.accepted
        ],
    }
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    summary = f"Scan finished: {len(result.active)} finding(s)"
    if result.accepted:
        summary += f", {len(result.accepted)} accepted"
    print(f"{summary}. Report written to {args.output}")

    counts = Counter(f.severity for f in result.active)
    for severity in SEVERITY_ORDER:
        if counts[severity]:
            print(f"  {severity}: {counts[severity]}")
    for f in sorted(result.active, key=lambda x: SEVERITY_ORDER.index(x.severity)):
        print(f"[{f.severity}] {f.check_id} {f.resource}: {f.title}")

    for risk in result.expired:
        print(
            f"warning: the accepted risk for {risk.check_id} {risk.resource} expired on "
            f"{risk.expires}, so the finding is active again",
            file=sys.stderr,
        )
    for risk in result.unused:
        print(
            f"note: the accepted risk for {risk.check_id} {risk.resource} matches nothing; "
            "remove it if it is no longer needed",
            file=sys.stderr,
        )

    if args.fail_on:
        limit = SEVERITY_ORDER.index(args.fail_on)
        if any(SEVERITY_ORDER.index(f.severity) <= limit for f in result.active):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
