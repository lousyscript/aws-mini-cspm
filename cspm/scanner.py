from cspm.checks.ec2 import check_security_groups
from cspm.checks.iam import check_iam
from cspm.checks.s3 import check_s3

# Add each new check function to this list.
CHECKS = [check_s3, check_security_groups, check_iam]


def run_all(session):
    findings = []
    for check in CHECKS:
        findings += check(session)
    return findings
