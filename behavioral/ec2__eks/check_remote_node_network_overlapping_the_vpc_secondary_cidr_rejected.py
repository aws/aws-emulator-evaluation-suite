"""remote-node-network-overlapping-the-vpc-secondary-cidr-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "remote-node-network-overlapping-the-vpc-secondary-cidr-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2", "eks"]

_PRIMARY = "10.81.0.0/16"
_SECONDARY = "10.82.0.0/16"
_CLEAR = "10.83.0.0/16"
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": "eks-remote-net"}, {"Key": "Name", "Value": name}]}]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an accepted call raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {got!r}")


def _code(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises, or ("<present>", "") when it answers."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return "<present>", ""


def _wait(probe, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eksrn-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "eks-remote-net"}])["Role"]["Arn"]

    def drop(n=name):
        try:
            iam.detach_role_policy(RoleName=n, PolicyArn=_CLUSTER_POLICY)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=n)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop)
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of shape {arn!r}, expected arn:aws:iam::<account>:role/<name>")
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    return arn


def _drop_vpc(ec2, vpc: str, budget_s: float = 600.0) -> None:
    """Delete the subnets, extra groups and the VPC, waiting through ENIs EKS still releases."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            vf = [{"Name": "vpc-id", "Values": [vpc]}]
            for sn in ec2.describe_subnets(Filters=vf)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            for g in ec2.describe_security_groups(Filters=vf)["SecurityGroups"]:
                if g["GroupName"] != "default":
                    ec2.delete_security_group(GroupId=g["GroupId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidVpcID.NotFound":
                return
            if code not in ("DependencyViolation", "InvalidGroup.InUse") or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_cluster(eks, name: str, budget_s: float = 900.0) -> None:
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait(lambda: _code(lambda: eks.describe_cluster(name=name)),
          lambda c: c[0] == "ResourceNotFoundException", budget_s=budget_s,
          what=f"cluster {name} deleted")


def _network(ctx, ec2) -> tuple[str, list[str]]:
    name = ctx.unique_name("sim2real-eksrn-net-")
    vpc = ec2.create_vpc(CidrBlock=_PRIMARY, TagSpecifications=_tag_spec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc: _drop_vpc(ec2, v))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    ec2.associate_vpc_cidr_block(VpcId=vpc, CidrBlock=_SECONDARY)
    _wait(lambda: {a["CidrBlock"]: a["CidrBlockState"]["State"] for a in
                   ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["CidrBlockAssociationSet"]},
          lambda m: m.get(_SECONDARY) == "associated", budget_s=120.0,
          what=f"secondary block {_SECONDARY} associated")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"need two available zones; got {zones!r}"
    subnets = [ec2.create_subnet(VpcId=vpc, AvailabilityZone=z, CidrBlock=f"10.81.{i}.0/24",
                                 TagSpecifications=_tag_spec("subnet", name))["Subnet"]["SubnetId"]
               for i, z in enumerate(zones[:2])]
    for sn in subnets:
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", sn), f"CreateSubnet returned SubnetId {sn!r}"
    return vpc, subnets


def _create(eks, name, role_arn, subnets, cidr):
    return eks.create_cluster(
        name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets},
        accessConfig={"authenticationMode": "API"},
        remoteNetworkConfig={"remoteNodeNetworks": [{"cidrs": [cidr]}]},
        tags={"sim2real": "eks-remote-net"})


@tags("axis:rejection", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """A hybrid remote node network equal to the VPC's secondary CIDR block is refused, though no
    subnet uses that block; a block clear of both VPC ranges is accepted on the same VPC.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_RemoteNodeNetwork.html
    """
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    role_arn = _role(ctx)
    _, subnets = _network(ctx, ec2)

    bad = ctx.unique_name("sim2real-eksrn-")
    ctx.on_cleanup(lambda n=bad: _drop_cluster(eks, n))
    got = None
    for attempt in range(8):
        got = _refusal(lambda: _create(eks, bad, role_arn, subnets, _SECONDARY))
        # A new role is briefly not assumable; that refusal is IAM propagation, not the subject.
        if "assume" not in got[1]:
            break
        time.sleep(2 ** min(attempt, 4))
    want = ("InvalidParameterException",
            f"Invalid remote node network: CIDR {_SECONDARY} overlaps with VPC CIDR {_SECONDARY}")
    assert got == want, f"a remote node network on the VPC's secondary block must be refused " \
                        f"with {want!r}; got {got!r}"
    gone = _code(lambda: eks.describe_cluster(name=bad))
    absent = ("ResourceNotFoundException", f"No cluster found for name: {bad}.")
    assert gone == absent, f"the refused create left a cluster: got {gone!r}, expected {absent!r}"

    good = ctx.unique_name("sim2real-eksrn-")
    ctx.on_cleanup(lambda n=good: _drop_cluster(eks, n))
    made = _create(eks, good, role_arn, subnets, _CLEAR)["cluster"]
    read = eks.describe_cluster(name=good)["cluster"]
    nets = [n["cidrs"] for n in read["remoteNetworkConfig"]["remoteNodeNetworks"]]
    assert made["status"] in ("CREATING", "ACTIVE") and nets == [[_CLEAR]], (
        f"the control cluster must be accepted with remote network {[[_CLEAR]]!r}; "
        f"got status {made['status']!r} and networks {nets!r}")
    _drop_cluster(eks, good)
    after = _code(lambda: eks.describe_cluster(name=good))
    absent = ("ResourceNotFoundException", f"No cluster found for name: {good}.")
    assert after == absent, f"the deleted control cluster answered {after!r}, expected {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
