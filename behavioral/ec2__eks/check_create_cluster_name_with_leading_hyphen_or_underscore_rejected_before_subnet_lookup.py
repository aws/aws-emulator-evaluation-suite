"""create-cluster-name-with-leading-hyphen-or-underscore-rejected-before-subnet-lookup."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-name-with-leading-hyphen-or-underscore-rejected-before-subnet-lookup"
GROUP = "cluster-name-validation"
SERVICES = ["ec2", "eks"]

_MARK = [{"Key": "sim2real", "Value": "eks-leading-char-name"}]
_ZONE_RULE = "Subnets specified must be in at least two different AZs"
_NAME_MESSAGE = (
    'The parameter name contains invalid characters. It should conform to the regular expression '
    '"^[0-9A-Za-z][A-Za-z0-9-_]*"In other words, it should start with a number or letter, and can '
    'contain numbers, letters, dashes, and underscores.'
)


def _marked(kind: str) -> list:
    return [{"ResourceType": kind, "Tags": _MARK}]


def _undo(fn, *missing: str):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _drop_cluster(eks, name: str) -> None:
    """Delete a cluster a faulty target accepted, and wait until it no longer describes."""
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
    raise AssertionError(f"cluster {name!r} still describes 900 s after DeleteCluster")


def _refused(ctx, eks, name: str, **request) -> tuple:
    """(code, message) CreateCluster answers; an accepted create is torn down and fails the check."""
    try:
        made = eks.create_cluster(name=name, tags={t["Key"]: t["Value"] for t in _MARK}, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _drop_cluster(eks, name))
    raise AssertionError(f"CreateCluster accepted {name!r}: status {made['cluster'].get('status')!r}")


@tags("axis:precedence", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cluster name starting with a hyphen or underscore is refused by the name rule before EKS reads
    the subnets from EC2, so the single-zone refusal loses; the same characters with a letter first
    pass the name rule, and EKS then reads the live subnet's zone and refuses the single zone.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateCluster.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    iam = ctx.client("iam")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
    ])["AvailabilityZones"])
    assert zones, "the region lists no available zone"

    vpc = ec2.create_vpc(CidrBlock="10.73.0.0/16", TagSpecifications=_marked("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"vpc id has an unexpected form: {vpc!r}"
    live = ec2.create_subnet(VpcId=vpc, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
                             TagSpecifications=_marked("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=live), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", live), f"subnet id has an unexpected form: {live!r}"

    role_name = ctx.unique_name("sim2real-xsvc-eksname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession"]}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=_MARK)["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"role arn has an unexpected form: {role_arn!r}")

    vpc_config = {"subnetIds": [live]}
    stem = ctx.unique_name("sim2real-xsvc-")
    for lead in ("-", "_"):
        got = _refused(ctx, eks, lead + stem, roleArn=role_arn, resourcesVpcConfig=vpc_config)
        assert got == ("InvalidParameterException", _NAME_MESSAGE), (
            f"a name led by {lead!r} must be refused by the name rule; got {got!r}")

    neighbour = stem + "_a-b"
    got = _refused(ctx, eks, neighbour, roleArn=role_arn, resourcesVpcConfig=vpc_config)
    assert got == ("InvalidParameterException", _ZONE_RULE), (
        f"a letter-led name with inner underscores and hyphens should pass the name rule and be "
        f"refused by the zone rule on the live subnet; got {got!r}")

    try:
        eks.describe_cluster(name=neighbour)
        absent = None
    except ClientError as exc:
        absent = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    want = ("ResourceNotFoundException", f"No cluster found for name: {neighbour}.")
    assert absent == want, f"the refused create should leave no cluster {want!r}; got {absent!r}"
    listed = {n for page in eks.get_paginator("list_clusters").paginate() for n in page["clusters"]}
    left = sorted({"-" + stem, "_" + stem, neighbour} & listed)
    assert left == [], f"refused creates left clusters behind: {left!r}"

    live_view = ec2.describe_subnets(SubnetIds=[live])["Subnets"]
    assert [s["State"] for s in live_view] == ["available"], (
        f"the live subnet should stay available and untouched; got {live_view!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
