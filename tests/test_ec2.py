"""EC2 check tests, run against a fake AWS (moto)."""
import boto3
from moto import mock_aws

from cspm.checks.ec2 import check_security_groups

REGION = "eu-north-1"


def make_session():
    return boto3.Session(
        aws_access_key_id="test", aws_secret_access_key="test", region_name=REGION
    )


def make_group(name):
    ec2 = make_session().client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    group_id = ec2.create_security_group(
        GroupName=name, Description=name, VpcId=vpc_id
    )["GroupId"]
    return ec2, group_id


def allow(ec2, group_id, protocol, from_port, to_port, cidr):
    permission = {"IpProtocol": protocol, "IpRanges": [{"CidrIp": cidr}]}
    if protocol != "-1":
        permission["FromPort"] = from_port
        permission["ToPort"] = to_port
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[permission])


@mock_aws
def test_ssh_open_to_world_is_flagged():
    ec2, gid = make_group("ssh-open")
    allow(ec2, gid, "tcp", 22, 22, "0.0.0.0/0")

    findings = check_security_groups(make_session())

    assert [f.check_id for f in findings] == ["EC2-001"]
    assert gid in findings[0].resource


@mock_aws
def test_ssh_from_a_single_ip_is_clean():
    ec2, gid = make_group("ssh-mine")
    allow(ec2, gid, "tcp", 22, 22, "203.0.113.7/32")

    assert check_security_groups(make_session()) == []


@mock_aws
def test_http_open_to_world_is_not_flagged():
    ec2, gid = make_group("web")
    allow(ec2, gid, "tcp", 80, 80, "0.0.0.0/0")

    assert check_security_groups(make_session()) == []


@mock_aws
def test_port_range_that_covers_ssh_is_flagged():
    ec2, gid = make_group("wide-range")
    allow(ec2, gid, "tcp", 0, 65535, "0.0.0.0/0")

    ids = sorted(f.check_id for f in check_security_groups(make_session()))

    assert ids == ["EC2-001", "EC2-001"]  # SSH and RDP are both inside the range


@mock_aws
def test_all_traffic_is_critical():
    ec2, gid = make_group("everything")
    allow(ec2, gid, "-1", None, None, "0.0.0.0/0")

    findings = check_security_groups(make_session())

    assert [f.check_id for f in findings] == ["EC2-002"]
    assert findings[0].severity == "CRITICAL"
