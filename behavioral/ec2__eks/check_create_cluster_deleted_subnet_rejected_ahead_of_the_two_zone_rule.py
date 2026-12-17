"""create-cluster-deleted-subnet-rejected-ahead-of-the-two-zone-rule."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-deleted-subnet-rejected-ahead-of-the-two-zone-rule"
GROUP = "cluster-subnet-validation"
SERVICES = ["ec2", "eks"]

_LABEL = [{"Key": "sim2real", "Value": "eks-deleted-subnet-order"}]
_ZONE_RULE = "Subnets specified must be in at least two different AZs"


def _labelled(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": _LABEL}]


def _cleanup(fn, *missing: str):
    """Run ``fn``; only the named not-found codes count as already done."""

    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _remove_cluster(eks, name: str) -> None:
    """Tear down a cluster a target wrongly accepted, waiting until DescribeCluster says it is gone."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 900
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"cluster {name!r} still present 900 s after DeleteCluster")


def _create_refusal(ctx, eks, name: str, role_arn: str, subnets: list) -> tuple:
    """(code, message) of a CreateCluster expected to be refused; an acceptance fails the check."""
    try:
        made = eks.create_cluster(name=name, roleArn=role_arn,
                                  resourcesVpcConfig={"subnetIds": subnets},
                                  tags={tag["Key"]: tag["Value"] for tag in _LABEL})
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _remove_cluster(eks, name))
    raise AssertionError(f"CreateCluster accepted {subnets!r}: {made['cluster'].get('status')!r}")


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """EKS resolves each subnet through EC2 before it applies the two-zone rule: one deleted subnet is
    refused as missing, while one live subnet in the same zone is refused by the zone rule.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/network-reqs.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    iam = ctx.client("iam")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"])
    assert zones, "the region lists no available zone"

    vpc = ec2.create_vpc(CidrBlock="10.74.0.0/16", TagSpecifications=_labelled("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"unexpected vpc id form {vpc!r}"

    kept = ec2.create_subnet(VpcId=vpc, CidrBlock="10.74.2.0/24", AvailabilityZone=zones[0],
                             TagSpecifications=_labelled("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_subnet(SubnetId=kept), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", kept), f"unexpected subnet id form {kept!r}"
    dropped = ec2.create_subnet(VpcId=vpc, CidrBlock="10.74.3.0/24", AvailabilityZone=zones[0],
                                TagSpecifications=_labelled("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_subnet(SubnetId=dropped), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", dropped), f"unexpected subnet id form {dropped!r}"
    ec2.delete_subnet(SubnetId=dropped)
    deadline = time.monotonic() + 120
    while True:
        try:
            ec2.describe_subnets(SubnetIds=[dropped])
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted subnet {dropped} still describes after 120 s")
        time.sleep(2)
    absent = ("InvalidSubnetID.NotFound", f"The subnet ID '{dropped}' does not exist")
    assert gone == absent, f"reading the deleted subnet should answer {absent!r}; got {gone!r}"

    role_name = ctx.unique_name("sim2real-xsvc-ekssub-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_LABEL)["Role"]["Arn"]
    ctx.on_cleanup(_cleanup(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"unexpected role arn form {role_arn!r}")

    control_name = ctx.unique_name("sim2real-xsvc-live-")
    got = _create_refusal(ctx, eks, control_name, role_arn, [kept])
    assert got == ("InvalidParameterException", _ZONE_RULE), (
        f"one live subnet should be refused by the two-zone rule; got {got!r}")

    broken_name = ctx.unique_name("sim2real-xsvc-gone-")
    got = _create_refusal(ctx, eks, broken_name, role_arn, [dropped])
    want = ("InvalidParameterException", f"The subnet ID '{dropped}' does not exist")
    assert got == want, f"one deleted subnet should be refused as missing {want!r}; got {got!r}"

    got = _create_refusal(ctx, eks, broken_name, role_arn, [kept, dropped])
    assert got == want, (
        f"a deleted subnet beside a live one in the same zone should still be refused as missing "
        f"{want!r}; got {got!r}")

    for name in (control_name, broken_name):
        try:
            eks.describe_cluster(name=name)
            seen = None
        except ClientError as exc:
            seen = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
        expected = ("ResourceNotFoundException", f"No cluster found for name: {name}.")
        assert seen == expected, f"a refused create should leave no cluster {expected!r}; got {seen!r}"
    listed = {n for page in eks.get_paginator("list_clusters").paginate() for n in page["clusters"]}
    left = sorted({control_name, broken_name} & listed)
    assert left == [], f"refused creates should list no cluster; got {left!r}"

    state = [s["State"] for s in ec2.describe_subnets(SubnetIds=[kept])["Subnets"]]
    assert state == ["available"], f"the live subnet should remain available; got {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
