"""IAM check tests, run against a fake AWS (moto)."""
import json
from datetime import datetime, timedelta, timezone

import boto3
from moto import mock_aws

from cspm.checks.iam import _check_access_keys, _grants_full_admin, check_iam


def make_session():
    return boto3.Session(
        aws_access_key_id="test", aws_secret_access_key="test", region_name="eu-north-1"
    )


def ids(findings):
    return sorted(f.check_id for f in findings)


@mock_aws
def test_console_user_without_mfa_is_flagged():
    iam = make_session().client("iam")
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Str0ng-Passw0rd!")

    flagged = [f for f in check_iam(make_session()) if f.check_id == "IAM-003"]

    assert [f.resource for f in flagged] == ["alice"]


@mock_aws
def test_user_without_console_access_is_not_flagged_for_mfa():
    iam = make_session().client("iam")
    iam.create_user(UserName="robot")  # no login profile, so no console access

    assert "IAM-003" not in ids(check_iam(make_session()))


@mock_aws
def test_console_user_with_mfa_is_clean():
    iam = make_session().client("iam")
    iam.create_user(UserName="bob")
    iam.create_login_profile(UserName="bob", Password="Str0ng-Passw0rd!")
    device = iam.create_virtual_mfa_device(VirtualMFADeviceName="bob-device")
    iam.enable_mfa_device(
        UserName="bob",
        SerialNumber=device["VirtualMFADevice"]["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    assert "IAM-003" not in ids(check_iam(make_session()))


@mock_aws
def test_old_access_key_is_flagged_but_new_key_is_not():
    iam = make_session().client("iam")
    iam.create_user(UserName="carol")
    iam.create_access_key(UserName="carol")

    assert _check_access_keys(iam, "carol") == []  # key was just created

    in_100_days = datetime.now(timezone.utc) + timedelta(days=100)
    old = _check_access_keys(iam, "carol", now=in_100_days)

    assert [f.check_id for f in old] == ["IAM-004"]


@mock_aws
def test_wildcard_admin_policy_is_flagged():
    iam = make_session().client("iam")
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }
    iam.create_policy(PolicyName="too-broad", PolicyDocument=json.dumps(document))

    flagged = [f for f in check_iam(make_session()) if f.check_id == "IAM-005"]

    assert [f.resource for f in flagged] == ["too-broad"]


def test_scoped_policy_is_not_full_admin():
    scoped = {
        "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::b/*"}
        ]
    }
    deny_all = {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}

    assert not _grants_full_admin(scoped)
    assert not _grants_full_admin(deny_all)  # a single statement and a Deny


class FakeIam:
    """A tiny stand-in client that returns a chosen account summary."""

    def __init__(self, summary):
        self.summary = summary

    def get_account_summary(self):
        return {"SummaryMap": self.summary}


def test_root_without_mfa_and_with_keys_is_flagged():
    from cspm.checks.iam import _check_root_account

    findings = _check_root_account(
        FakeIam({"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 1})
    )

    assert ids(findings) == ["IAM-001", "IAM-002"]


def test_root_with_mfa_and_no_keys_is_clean():
    from cspm.checks.iam import _check_root_account

    assert _check_root_account(
        FakeIam({"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0})
    ) == []
