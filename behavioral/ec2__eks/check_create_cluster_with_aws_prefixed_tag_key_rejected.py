"""create-cluster-with-aws-prefixed-tag-key-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-with-aws-prefixed-tag-key-rejected"
GROUP = "validation"
SERVICES = ["ec2", "eks"]

_VERSION = "1.35"
_CLUSTER_POLICIES = ["AmazonEKSClusterPolicy"]


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c1",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """CreateCluster refuses a tag key with the reserved aws: prefix with its exact message; no
    cluster exists and the subnets' VPC still holds only its default security group.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/eks-using-tags.html"""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    subnets = _network(ctx)
    vpc = ec2.describe_subnets(SubnetIds=subnets[:1])["Subnets"][0]["VpcId"]
    role = _role(ctx, "eks.amazonaws.com", _CLUSTER_POLICIES)
    cluster = ctx.unique_name("sim2real-xsvc-awstag-")
    reserved = "aws:cost-center"
    before = _vpc_groups(ec2, vpc)
    assert sorted(before.values()) == ["default"], (
        f"a new VPC lists only its default security group; got {sorted(before.values())!r}")

    # A target that wrongly accepts the request made a cluster: delete it with the check.
    ctx.on_cleanup(lambda: _delete_cluster(eks, cluster))
    try:
        _retry_role(lambda: eks.create_cluster(
            name=cluster, version=_VERSION, roleArn=role,
            resourcesVpcConfig={"subnetIds": subnets},
            tags={"sim2real": CHECK, reserved: "team"}))
        got = ("<created>", "")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert got == ("BadRequestException", _RESERVED_MESSAGE), (
        f"a reserved tag key must be refused; got {got!r}")

    try:
        eks.describe_cluster(name=cluster)
        after = ("<described>", "")
    except ClientError as exc:
        after = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    assert after == ("ResourceNotFoundException", f"No cluster found for name: {cluster}."), (
        f"the refused cluster must not exist; got {after!r}")
    after = _vpc_groups(ec2, vpc)
    assert after == before, (
        "the refused cluster must add no security group to its VPC; "
        f"names before {sorted(before.values())!r}, after {sorted(after.values())!r}")


def _vpc_groups(ec2, vpc: str) -> dict[str, str]:
    """Security group id to name for every group the VPC holds."""
    groups: dict[str, str] = {}
    for page in ec2.get_paginator("describe_security_groups").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}]):
        groups.update({g["GroupId"]: g["GroupName"] for g in page["SecurityGroups"]})
    return groups


_RESERVED_MESSAGE = (
    "Invalid tag key. Customers cannot set tag keys starting with aws: (case insensitive)"
)


def _retry_role(call):
    """EKS refuses a role IAM has not propagated yet; retry that refusal a bounded number of times."""
    for attempt in range(8):
        try:
            return call()
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterException" or "role" not in err["Message"].lower() \
                    or attempt == 7:
                raise
        time.sleep(5 * (attempt + 1))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, principal: str, policies: list[str]) -> str:
    """A role trusting ``principal`` with the named AWS managed policies attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in policies:
        policy_arn = f"arn:{arn.split(':')[1]}:iam::aws:policy/{policy}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy_arn)
        ctx.on_cleanup(_teardown(
            lambda p=policy_arn: iam.detach_role_policy(RoleName=name, PolicyArn=p),
            "NoSuchEntity"))
    return arn


def _network(ctx) -> list[str]:
    """A VPC of the check's own with one subnet in each of two available zones."""
    ec2 = ctx.client("ec2")
    marks = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": CHECK}]
    zones = sorted(z["ZoneId"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"two available zones are needed; got {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.67.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_held(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.67.{i * 32}.0/19", AvailabilityZoneId=zone,
                                TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}]
                                )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=sid: _delete_held(
            lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
        subnets.append(sid)
    return subnets


def _delete_held(delete, not_found: str) -> None:
    """Delete while EKS still releases its network interfaces; bounded, backing off."""
    delay = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(60.0, delay * 1.8)


def _gone(read, not_found: str, cap_s: float) -> None:
    """Poll ``read`` until it raises ``not_found``; raise when it still answers at the deadline."""
    deadline = time.monotonic() + cap_s
    delay = 2.0
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == not_found:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still present {cap_s:.0f}s after its delete")
        time.sleep(delay)
        delay = min(30.0, delay * 1.5)


def _delete_cluster(eks, cluster: str) -> None:
    try:
        eks.delete_cluster(name=cluster)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _gone(lambda: eks.describe_cluster(name=cluster), "ResourceNotFoundException", 900.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
