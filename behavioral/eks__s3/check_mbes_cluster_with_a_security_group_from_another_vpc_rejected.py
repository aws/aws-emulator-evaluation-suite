"""mbes-cluster-with-a-security-group-from-another-vpc-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mbes-cluster-with-a-security-group-from-another-vpc-rejected"
GROUP = "validation"
SERVICES = ["eks", "s3"]

#: A cluster deleted while still CREATING is gone in ~10-15 min; the bound is the tail.
#: A ceiling to fail at, never an asserted latency.
_CLUSTER_GONE_DEADLINE_S = 1500.0
#: A fresh cluster role is not yet usable by EKS for a few seconds (measured); bounded retry.
_ROLE_DEADLINE_S = 180.0
_EKS_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
#: AZs EKS does not place control planes in (create_cluster answers UnsupportedAvailabilityZone).
_EKS_UNSUPPORTED_AZ_IDS = {"use1-az3", "usw1-az2", "cac1-az3"}
_RES_TAGS = [{"Key": "sim2real", "Value": "true"}, {"Key": "sim2real:check", "Value": CHECK}]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateCluster rejects a security group from another VPC than its subnets with
    InvalidParameterException naming the VPC and creates nothing; the same request with a group
    of the subnets' own VPC is accepted (CREATING, subnets and group read back), then deleted.
    """
    eks, ec2 = ctx.client("eks"), ctx.client("ec2")
    vpc, subnets, own_sg = _default_network(ctx, ec2)
    foreign_vpc, foreign_sg = _foreign_group(ctx, ec2)
    role_arn = _cluster_role(ctx)

    good, bad = ctx.unique_name("sim2real-mbes-"), ctx.unique_name("sim2real-mbes-")

    def create(name, sg):
        return eks.create_cluster(name=name, roleArn=role_arn, tags={t["Key"]: t["Value"] for t in _RES_TAGS},
                                  resourcesVpcConfig={"subnetIds": subnets, "securityGroupIds": [sg]})["cluster"]

    # Positive control first: proves the role is usable, so the refusal below is the group alone
    # (a fresh role's propagation refusal has the same code); only securityGroupIds differs.
    ctx.on_cleanup(lambda: _drop_cluster(eks, good))
    cluster = _retry_role_refusal(lambda: create(good, own_sg))
    assert cluster["status"] == "CREATING", f"the control cluster should be CREATING, reads {cluster['status']!r}"
    cfg = eks.describe_cluster(name=good)["cluster"]["resourcesVpcConfig"]
    assert (sorted(cfg["subnetIds"]), cfg["securityGroupIds"], cfg["vpcId"]) == (sorted(subnets), [own_sg], vpc), (
        f"the control cluster should read back {subnets} / {own_sg} in {vpc}, reads {cfg!r}")

    ctx.on_cleanup(lambda: _drop_cluster(eks, bad))
    code, msg = _refusal(lambda: create(bad, foreign_sg))
    assert code == "InvalidParameterException", (
        f"a security group from another VPC should be InvalidParameterException, got {code!r}: {msg[:200]!r}")
    expected = (f"Security group(s) [{foreign_sg}] are not (in/associated to) the same VPC as the subnets. "
                f"Please specify a security group that is associated with the VPC: {vpc}")
    assert msg == expected, f"expected the exact refusal {expected!r}, got {msg!r}"
    absent, absent_msg = _refusal(lambda: eks.describe_cluster(name=bad))
    assert absent == "ResourceNotFoundException", f"the refused cluster must not exist, DescribeCluster gave {absent!r}"
    assert absent_msg == f"No cluster found for name: {bad}.", (
        f"expected the exact not-found message for {bad!r}, got {absent_msg!r}")
    assert foreign_vpc != vpc, "the foreign group must come from a different VPC"


def _default_network(ctx, ec2):
    """The shared network, its network subnets in the first two EKS-supported zones, its default SG."""
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert vpcs, "this check places the control plane in the region's shared network; none exists"
    vpc = vpcs[0]["VpcId"]
    zone_ids = {z["ZoneName"]: z["ZoneId"] for z in ec2.describe_availability_zones()["AvailabilityZones"]}
    subs = sorted((s for s in ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
        if zone_ids.get(s["AvailabilityZone"]) not in _EKS_UNSUPPORTED_AZ_IDS), key=lambda s: s["AvailabilityZone"])
    assert len(subs) >= 2, f"the shared network {vpc} needs network subnets in two EKS-supported zones"
    sg = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                               {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert sg, f"the shared network {vpc} has no default security group"
    return vpc, [s["SubnetId"] for s in subs[:2]], sg[0]["GroupId"]


def _foreign_group(ctx, ec2):
    """A minted VPC holding one security group (nothing ever attaches to it)."""
    state: dict = {}

    def drop():
        for key, fn, gone in (("sg", lambda: ec2.delete_security_group(GroupId=state["sg"]), "InvalidGroup.NotFound"),
                              ("vpc", lambda: ec2.delete_vpc(VpcId=state["vpc"]), "InvalidVpcID.NotFound")):
            if key not in state:
                continue
            try:
                fn()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != gone:
                    raise

    ctx.on_cleanup(drop)
    state["vpc"] = ec2.create_vpc(CidrBlock="10.90.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _RES_TAGS}])["Vpc"]["VpcId"]
    state["sg"] = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-mbes-foreign-"), Description="sim2real mbes foreign group",
        VpcId=state["vpc"], TagSpecifications=[{"ResourceType": "security-group", "Tags": _RES_TAGS}])["GroupId"]
    return state["vpc"], state["sg"]


def _cluster_role(ctx) -> str:
    """The stack's cluster role: trusted by EKS, AmazonEKSClusterPolicy attached."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-mbes-cluster-")

    def drop():
        try:
            for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
                iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)  # registered FIRST of the role's users -> runs after the clusters are gone
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_RES_TAGS)["Role"]["Arn"]
    iam.attach_role_policy(RoleName=name, PolicyArn=_EKS_CLUSTER_POLICY)
    return arn


def _retry_role_refusal(fn):
    """fn(), retrying ONLY EKS's not-yet-usable-role refusal of a fresh role, bounded."""
    deadline = time.monotonic() + _ROLE_DEADLINE_S
    while True:
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            fresh = err["Code"] == "InvalidParameterException" and "role" in err.get("Message", "").lower()
            if not fresh or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _drop_cluster(eks, name):
    """Delete (EKS accepts it while CREATING) and wait until DescribeCluster is not-found.

    A cluster still described at the deadline raises."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + _CLUSTER_GONE_DEADLINE_S
    while time.monotonic() < deadline:
        if _code(lambda: eks.describe_cluster(name=name)) == "ResourceNotFoundException":
            return
        time.sleep(20)  # an EKS control plane takes minutes to delete
    raise RuntimeError(f"cluster {name} still described {_CLUSTER_GONE_DEADLINE_S}s after its delete")


def _refusal(fn):
    """(code, message) of the error fn() raises; RAISES if fn() succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused, but it succeeded")


def _code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
