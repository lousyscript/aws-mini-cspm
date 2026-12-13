"""S3 checks: public buckets.

Every check function takes a boto3 Session and returns a list of Finding objects.
"""
import sys

from botocore.exceptions import ClientError

from cspm.models import Finding

BLOCK_PUBLIC_ACCESS_SETTINGS = [
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
]


def check_s3(session):
    s3 = session.client("s3")
    findings = []

    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            findings += _check_block_public_access(s3, name)
            findings += _check_public_policy(s3, name)
        except ClientError as err:
            # One unreadable bucket must not stop the whole scan.
            code = err.response["Error"]["Code"]
            print(f"warning: could not check bucket {name}: {code}", file=sys.stderr)

    return findings


def _check_block_public_access(s3, name):
    try:
        config = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
            config = {}  # no configuration at all means nothing is blocked
        else:
            raise

    off = [s for s in BLOCK_PUBLIC_ACCESS_SETTINGS if not config.get(s, False)]
    if not off:
        return []

    return [
        Finding(
            check_id="S3-001",
            title="Block Public Access is not fully enabled",
            severity="MEDIUM",
            resource=name,
            detail="Settings off or missing: " + ", ".join(off),
            remediation="Turn on all four Block Public Access settings for the bucket.",
        )
    ]


def _check_public_policy(s3, name):
    try:
        status = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return []  # no bucket policy, nothing to flag here
        raise

    if not status.get("IsPublic"):
        return []

    return [
        Finding(
            check_id="S3-002",
            title="Bucket policy allows public access",
            severity="HIGH",
            resource=name,
            detail="AWS evaluates the bucket policy as public (for example Principal \"*\").",
            remediation="Remove the public statement, or restrict the Principal and add conditions.",
        )
    ]
