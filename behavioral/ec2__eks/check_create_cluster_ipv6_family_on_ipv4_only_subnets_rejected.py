"""create-cluster-ipv6-family-on-ipv4-only-subnets-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-ipv6-family-on-ipv4-only-subnets-rejected"
GROUP = "cluster"
SERVICES = ["ec2", "eks"]

_EKS_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{17}$")
_SUBNET_ID = re.compile(r"^subnet-[0-9a-f]{17}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code is not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, default: float) -> float:
    left = ctx.time_left()
    return default if left is None else left


def _poll(probe, what: str, budget_s: float) -> None:
    """Call ``probe`` with backoff until it returns True; raise once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while not probe():
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)  # backoff: EKS provisions and releases its interfaces over minutes
        delay = min(delay * 1.5, 15.0)


def _cluster_status(eks, name: str) -> str | None:
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_cluster(eks, name: str, budget_s: float) -> None:
    """Delete the cluster once it has left CREATING, then wait until DescribeCluster misses it."""
    _poll(lambda: _cluster_status(eks, name) != "CREATING", f"cluster {name} leaving CREATING",
          budget_s)
    if _cluster_status(eks, name) is None:
        return
    eks.delete_cluster(name=name)
    _poll(lambda: _cluster_status(eks, name) is None, f"cluster {name} deletion", budget_s)


def _drop_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet once the interfaces EKS placed in it are released."""
    _poll(lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        f"interfaces in {subnet_id} released", 600.0)
    ec2.delete_subnet(SubnetId=subnet_id)


def _drop_vpc(ec2, vpc_id: str) -> None:
    """Delete the VPC once only its default security group is left in it."""
    _poll(lambda: [g["GroupName"] for g in ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["SecurityGroups"]] == ["default"],
        f"security groups in {vpc_id} released", 600.0)
    ec2.delete_vpc(VpcId=vpc_id)


def _accepted(eks, kwargs: dict) -> dict:
    """CreateCluster's cluster; retries only while EKS cannot yet assume the new role."""
    for attempt in range(10):
        try:
            return eks.create_cluster(**kwargs)["cluster"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterException"
                    or "role" not in err.get("Message", "").lower() or attempt == 9):
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("CreateCluster retry loop ended without an answer")


def _refused(eks, kwargs: dict) -> tuple[str, str]:
    """CreateCluster's (code, message); an accepted call raises."""
    try:
        result = eks.create_cluster(**kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"CreateCluster was accepted: {result['cluster']['status']!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """CreateCluster with ipFamily ipv6 is refused when its subnets carry no IPv6 CIDR block, and
    creates no cluster, while the same role and subnets with the ipv4 family are accepted.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_KubernetesNetworkConfigRequest.html
    """
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]},
        {"Name": "opt-in-status", "Values": ["opt-in-not-required"]},
    ])["AvailabilityZones"])[:2]
    assert len(zones) == 2, f"the Region listed {len(zones)} default availability zones"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.77.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-eks6-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _drop_vpc(ec2, vpc_id), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), f"CreateVpc returned an id of unexpected shape ({len(vpc_id)})"

    subnets = []
    for zone, cidr in zip(zones, ("10.77.0.0/26", "10.77.0.64/26")):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet",
                                "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=subnet_id: _drop_subnet(ec2, s),
                                 "InvalidSubnetID.NotFound"))
        assert _SUBNET_ID.match(subnet_id), "CreateSubnet returned an id of unexpected shape"
        subnets.append(subnet_id)

    described = ec2.describe_subnets(SubnetIds=subnets)["Subnets"]
    v6 = [s.get("Ipv6CidrBlockAssociationSet", []) for s in described]
    assert v6 == [[], []], f"subnets made without an IPv6 block read back associations {v6!r}"

    role_name = ctx.unique_name("sim2real-xsvc-eks6-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_EKS_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _drop_role() -> None:
        _teardown(lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")()

    ctx.on_cleanup(_drop_role)
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        "CreateRole returned an ARN of unexpected shape"
    )
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_POLICY)

    twin = ctx.unique_name("sim2real-xsvc-eks4-")
    ctx.on_cleanup(_teardown(lambda: _remove_cluster(eks, twin, 1200.0),
                             "ResourceNotFoundException"))
    made = _accepted(eks, {
        "name": twin, "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": subnets},
        "kubernetesNetworkConfig": {"ipFamily": "ipv4"},
        "tags": {"sim2real": CHECK},
    })
    assert (made["name"], made["status"]) == (twin, "CREATING"), (
        f"the ipv4 twin was accepted as {made['status']!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-eks6-")
    ctx.on_cleanup(_teardown(lambda: _remove_cluster(eks, name, 900.0),
                             "ResourceNotFoundException"))
    got = _refused(eks, {
        "name": name, "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": subnets},
        "kubernetesNetworkConfig": {"ipFamily": "ipv6"},
        "tags": {"sim2real": CHECK},
    })
    assert got == ("InvalidParameterException",
                   "Subnets specified must have ipv6 cidr block associated for an ipv6 cluster"), (
        f"CreateCluster with ipFamily ipv6 on IPv4-only subnets answered {got!r}"
    )

    try:
        eks.describe_cluster(name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        absent = (err["Code"], err.get("Message", ""))
    else:
        absent = None
    assert absent == ("ResourceNotFoundException", f"No cluster found for name: {name}."), (
        f"the refused CreateCluster left a readable cluster: {absent!r}"
    )
    listed: list[str] = []

    def _twin_listed() -> bool:
        listed[:] = [c for page in eks.get_paginator("list_clusters").paginate()
                     for c in page["clusters"]]
        return twin in listed

    _poll(_twin_listed, "the ipv4 twin appearing in ListClusters", 120.0)
    assert name not in listed, "ListClusters listed the name of the refused CreateCluster"

    _poll(lambda: _cluster_status(eks, twin) != "CREATING", "the ipv4 twin leaving CREATING",
          min(1200.0, _left(ctx, 1500.0) - 500.0))
    cluster = eks.describe_cluster(name=twin)["cluster"]
    seen = (cluster["status"], cluster["kubernetesNetworkConfig"]["ipFamily"],
            cluster["resourcesVpcConfig"]["vpcId"] == vpc_id,
            sorted(cluster["resourcesVpcConfig"]["subnetIds"]) == sorted(subnets))
    assert seen == ("ACTIVE", "ipv4", True, True), (
        f"the ipv4 twin read back (status, family, in own VPC, on own subnets) = {seen!r}"
    )

    _remove_cluster(eks, twin, min(900.0, _left(ctx, 1200.0) - 200.0))
    assert _cluster_status(eks, twin) is None, "the deleted ipv4 twin is still readable"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
