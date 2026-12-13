"""EC2 checks: security groups open to the whole internet."""
from cspm.models import Finding

# Management ports that should never be reachable from anywhere.
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
WORLD_IPV4 = "0.0.0.0/0"
WORLD_IPV6 = "::/0"


def check_security_groups(session):
    ec2 = session.client("ec2")
    findings = []

    # describe_security_groups returns results in pages. The paginator keeps
    # asking for the next page, so groups after the first page are not missed.
    paginator = ec2.get_paginator("describe_security_groups")
    for page in paginator.paginate():
        for group in page["SecurityGroups"]:
            for rule in group.get("IpPermissions", []):
                if _open_to_world(rule):
                    findings += _findings_for_rule(group, rule)

    return findings


def _open_to_world(rule):
    ipv4 = any(r.get("CidrIp") == WORLD_IPV4 for r in rule.get("IpRanges", []))
    ipv6 = any(r.get("CidrIpv6") == WORLD_IPV6 for r in rule.get("Ipv6Ranges", []))
    return ipv4 or ipv6


def _findings_for_rule(group, rule):
    label = f"{group['GroupId']} ({group['GroupName']})"

    # IpProtocol "-1" means every protocol and every port.
    if rule.get("IpProtocol") == "-1":
        return [
            Finding(
                check_id="EC2-002",
                title="Security group allows all traffic from the internet",
                severity="CRITICAL",
                resource=label,
                detail="An inbound rule allows all protocols and ports from 0.0.0.0/0 or ::/0.",
                remediation="Remove the rule and allow only the specific ports and sources you need.",
            )
        ]

    findings = []
    start, end = rule.get("FromPort"), rule.get("ToPort")
    if start is None or end is None:
        return findings

    for port, name in ADMIN_PORTS.items():
        if start <= port <= end:
            findings.append(
                Finding(
                    check_id="EC2-001",
                    title=f"{name} (port {port}) is open to the internet",
                    severity="HIGH",
                    resource=label,
                    detail=f"An inbound rule covering ports {start}-{end} allows 0.0.0.0/0 or ::/0.",
                    remediation=f"Restrict {name} to your own IP (a /32), or use AWS Systems Manager Session Manager.",
                )
            )
    return findings
