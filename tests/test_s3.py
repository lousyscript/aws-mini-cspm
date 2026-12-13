"""Tests run against a fake AWS (moto), so they never touch your real account."""
import json

import boto3
from moto import mock_aws

from cspm.checks.s3 import check_s3

REGION = "eu-north-1"
LOCATION = {"LocationConstraint": REGION}
ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


def make_session():
    return boto3.Session(
        aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION
    )


@mock_aws
def test_bucket_without_block_public_access_is_flagged():
    s3 = make_session().client("s3")
    s3.create_bucket(Bucket="no-block", CreateBucketConfiguration=LOCATION)

    findings = check_s3(make_session())

    assert [f.check_id for f in findings] == ["S3-001"]
    assert findings[0].resource == "no-block"


@mock_aws
def test_bucket_with_everything_blocked_is_clean():
    s3 = make_session().client("s3")
    s3.create_bucket(Bucket="safe", CreateBucketConfiguration=LOCATION)
    s3.put_public_access_block(Bucket="safe", PublicAccessBlockConfiguration=ALL_ON)

    assert check_s3(make_session()) == []


@mock_aws
def test_public_policy_is_flagged():
    s3 = make_session().client("s3")
    s3.create_bucket(Bucket="leaky", CreateBucketConfiguration=LOCATION)
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "PublicRead",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::leaky/*",
        }],
    }
    s3.put_bucket_policy(Bucket="leaky", Policy=json.dumps(policy))

    ids = sorted(f.check_id for f in check_s3(make_session()))

    assert ids == ["S3-001", "S3-002"]
