"""Tests for the accepted-risks feature."""
from datetime import date

import boto3
import pytest
from moto import mock_aws

import main as cli
from cspm.accepted import AcceptedRisk, apply_accepted, load_accepted
from cspm.models import Finding


def finding(check_id="S3-001", resource="my-bucket", severity="MEDIUM"):
    return Finding(check_id, "title", severity, resource, "detail", "fix")


def write(tmp_path, text):
    path = tmp_path / "accepted.toml"
    path.write_text(text, encoding="utf-8")
    return path


# ---------- loading the file ----------

def test_valid_file_is_loaded(tmp_path):
    path = write(tmp_path, """
[[accepted]]
check_id = "IAM-003"
resource = "lab-user"
reason = "Lab user, no production access"
expires = 2027-06-30
""")

    risks = load_accepted(path)

    assert risks == [AcceptedRisk("IAM-003", "lab-user", "Lab user, no production access", date(2027, 6, 30))]


def test_missing_reason_is_rejected(tmp_path):
    path = write(tmp_path, '[[accepted]]\ncheck_id = "S3-001"\nresource = "b"\n')

    with pytest.raises(ValueError, match="reason"):
        load_accepted(path)


def test_empty_reason_is_rejected(tmp_path):
    path = write(tmp_path, '[[accepted]]\ncheck_id = "S3-001"\nresource = "b"\nreason = "  "\n')

    with pytest.raises(ValueError, match="reason"):
        load_accepted(path)


def test_quoted_date_is_rejected(tmp_path):
    path = write(tmp_path, '[[accepted]]\ncheck_id = "S3-001"\nresource = "b"\nreason = "r"\nexpires = "2027-06-30"\n')

    with pytest.raises(ValueError, match="expires"):
        load_accepted(path)


# ---------- applying it ----------

def test_matching_finding_is_accepted_and_others_stay_active():
    risks = [AcceptedRisk("S3-001", "my-bucket", "reason")]
    other = finding(resource="other-bucket")

    result = apply_accepted([finding(), other], risks)

    assert [f.resource for f, _ in result.accepted] == ["my-bucket"]
    assert result.active == [other]


def test_resource_pattern_matches_several_resources():
    risks = [AcceptedRisk("S3-001", "cspm-test-*", "temporary test buckets")]
    findings = [finding(resource="cspm-test-1"), finding(resource="cspm-test-2"), finding(resource="prod")]

    result = apply_accepted(findings, risks)

    assert len(result.accepted) == 2
    assert [f.resource for f in result.active] == ["prod"]


def test_check_id_must_match_too():
    risks = [AcceptedRisk("S3-002", "my-bucket", "reason")]

    result = apply_accepted([finding()], risks)  # finding is S3-001

    assert result.accepted == []
    assert len(result.active) == 1


def test_expired_acceptance_no_longer_hides_the_finding():
    risks = [AcceptedRisk("S3-001", "my-bucket", "reason", expires=date(2026, 1, 1))]

    result = apply_accepted([finding()], risks, today=date(2026, 6, 1))

    assert len(result.active) == 1
    assert result.expired == risks


def test_acceptance_is_valid_through_its_last_day():
    risks = [AcceptedRisk("S3-001", "my-bucket", "reason", expires=date(2026, 6, 1))]

    result = apply_accepted([finding()], risks, today=date(2026, 6, 1))

    assert len(result.accepted) == 1


def test_entry_that_matches_nothing_is_reported_as_unused():
    risks = [AcceptedRisk("EC2-001", "sg-gone", "reason")]

    result = apply_accepted([finding()], risks)

    assert result.unused == risks


# ---------- the command line, end to end (against fake AWS) ----------

def prepare_environment(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@mock_aws
def test_fail_on_returns_1_for_active_findings(tmp_path, monkeypatch):
    prepare_environment(monkeypatch)
    # The fake account has no root MFA, which is a CRITICAL finding (IAM-001).
    code = cli.main(["--output", str(tmp_path / "r.json"), "--accepted", str(write(tmp_path, "")), "--fail-on", "CRITICAL"])

    assert code == 1


@mock_aws
def test_accepting_the_finding_makes_the_scan_pass(tmp_path, monkeypatch):
    prepare_environment(monkeypatch)
    accepted = write(tmp_path, """
[[accepted]]
check_id = "IAM-001"
resource = "root account"
reason = "Fake test account"
""")

    code = cli.main(["--output", str(tmp_path / "r.json"), "--accepted", str(accepted), "--fail-on", "CRITICAL"])

    assert code == 0


def test_a_broken_accepted_file_stops_the_scan_with_code_2(tmp_path):
    bad = write(tmp_path, '[[accepted]]\ncheck_id = "S3-001"\n')

    assert cli.main(["--accepted", str(bad)]) == 2
