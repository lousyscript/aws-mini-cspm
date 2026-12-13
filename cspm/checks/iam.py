"""IAM checks: root account, users without MFA, old access keys, wildcard admin policies.

IAM is a global service, so these checks do not depend on the region.
"""
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from cspm.models import Finding

MAX_KEY_AGE_DAYS = 90


def check_iam(session):
    iam = session.client("iam")
    findings = []

    findings += _check_root_account(iam)

    # list_users is paginated, so use a paginator.
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            findings += _check_user_mfa(iam, name)
            findings += _check_access_keys(iam, name)

    findings += _check_admin_policies(iam)
    return findings


def _check_root_account(iam):
    summary = iam.get_account_summary()["SummaryMap"]
    findings = []

    if not summary.get("AccountMFAEnabled"):
        findings.append(
            Finding(
                check_id="IAM-001",
                title="Root account has no MFA",
                severity="CRITICAL",
                resource="root account",
                detail="The root user can do anything in the account, and MFA is not enabled.",
                remediation="Enable MFA on the root user, ideally with two devices.",
            )
        )
    if summary.get("AccountAccessKeysPresent"):
        findings.append(
            Finding(
                check_id="IAM-002",
                title="Root account has access keys",
                severity="CRITICAL",
                resource="root account",
                detail="Long-lived access keys exist for the root user.",
                remediation="Delete the root access keys and use IAM users or roles instead.",
            )
        )
    return findings


def _check_user_mfa(iam, name):
    # Only users who can sign in to the console need MFA for that sign-in.
    try:
        iam.get_login_profile(UserName=name)
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchEntity":
            return []  # no console password, so nothing to flag
        raise

    if iam.list_mfa_devices(UserName=name)["MFADevices"]:
        return []

    return [
        Finding(
            check_id="IAM-003",
            title="Console user has no MFA",
            severity="HIGH",
            resource=name,
            detail="The user has a console password but no MFA device.",
            remediation="Assign an MFA device to the user, or remove console access.",
        )
    ]


def _check_access_keys(iam, name, now=None):
    # `now` can be passed in, which lets tests pretend time has passed.
    now = now or datetime.now(timezone.utc)
    findings = []

    for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
        if key["Status"] != "Active":
            continue
        age_days = (now - key["CreateDate"]).days
        if age_days > MAX_KEY_AGE_DAYS:
            findings.append(
                Finding(
                    check_id="IAM-004",
                    title=f"Access key older than {MAX_KEY_AGE_DAYS} days",
                    severity="MEDIUM",
                    # Show only the last 4 characters of the key ID.
                    resource=f"{name} (key ...{key['AccessKeyId'][-4:]})",
                    detail=f"The key is {age_days} days old and still active.",
                    remediation="Create a new key, switch to it, then delete the old one. Prefer roles when possible.",
                )
            )
    return findings


def _check_admin_policies(iam):
    findings = []
    # Scope="Local" means customer-managed policies, not AWS-managed ones.
    for page in iam.get_paginator("list_policies").paginate(Scope="Local"):
        for policy in page["Policies"]:
            version = iam.get_policy_version(
                PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"]
            )
            document = version["PolicyVersion"]["Document"]
            if _grants_full_admin(document):
                findings.append(
                    Finding(
                        check_id="IAM-005",
                        title="Policy allows all actions on all resources",
                        severity="HIGH",
                        resource=policy["PolicyName"],
                        detail='A statement has Effect "Allow", Action "*" and Resource "*".',
                        remediation="Replace the wildcards with the specific actions and resources that are needed.",
                    )
                )
    return findings


def _as_list(value):
    return value if isinstance(value, list) else [value]


def _grants_full_admin(document):
    # "Statement" can be a single statement or a list of them.
    for statement in _as_list(document.get("Statement", [])):
        if statement.get("Effect") != "Allow":
            continue
        if "*" in _as_list(statement.get("Action", [])) and "*" in _as_list(
            statement.get("Resource", [])
        ):
            return True
    return False
