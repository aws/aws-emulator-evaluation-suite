"""create-cluster-security-group-outside-subnet-vpc-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-security-group-outside-subnet-vpc-rejected"
GROUP = "cluster"
SERVICES = ["ec2", "eks"]

_EKS_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_VPC_ID = re.compile(r"^vpc-[0-9a-f]{17}$")
_GROUP_ID = re.compile(r"^sg-[0-9a-f]{17}$")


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
        time.sleep(delay)  # backoff: a cluster is created and deleted over minutes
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


def _drop_group(ec2, group_id: str) -> None:
    """Delete the security group once no network interface still carries it."""
    _poll(lambda: not ec2.describe_network_interfaces(
        Filters=[{"Name": "group-id", "Values": [group_id]}])["NetworkInterfaces"],
        f"interfaces holding {group_id} released", 600.0)
    ec2.delete_security_group(GroupId=group_id)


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
    """CreateCluster is refused when a security group it names lives in a VPC other than the
    subnets' VPC, and creates no cluster, while the same role and subnets with a group in the
    subnets' own VPC are accepted.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/sec-group-reqs.html
    """
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    network = ctx.network()
    subnets = [network.subnets[zone] for zone in network.availability_zones[:2]]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-eksv-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert _VPC_ID.match(vpc_id), "CreateVpc returned an id of unexpected shape"
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-eksg-"), Description="sim2real cluster group",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=group_id),
                             "InvalidGroup.NotFound"))
    assert _GROUP_ID.match(group_id), "CreateSecurityGroup returned an id of unexpected shape"
    local_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-eksl-"), Description="sim2real same-VPC group",
        VpcId=network.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: _drop_group(ec2, local_id), "InvalidGroup.NotFound"))
    assert _GROUP_ID.match(local_id), "CreateSecurityGroup returned an id of unexpected shape"

    group_vpcs = {g["GroupId"]: g["VpcId"] for g in ec2.describe_security_groups(
        GroupIds=[group_id, local_id])["SecurityGroups"]}
    subnet_vpcs = {s["VpcId"] for s in ec2.describe_subnets(SubnetIds=subnets)["Subnets"]}
    placed = (group_vpcs == {group_id: vpc_id, local_id: network.vpc_id},
              subnet_vpcs == {network.vpc_id})
    assert placed == (True, True), (
        f"(groups in their VPCs, subnets in the shared VPC) read back as {placed!r}"
    )

    role_name = ctx.unique_name("sim2real-xsvc-eksr-")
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

    twin = ctx.unique_name("sim2real-xsvc-eksk-")
    ctx.on_cleanup(_teardown(lambda: _remove_cluster(eks, twin, 1200.0),
                             "ResourceNotFoundException"))
    made = _accepted(eks, {
        "name": twin, "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": subnets, "securityGroupIds": [local_id]},
        "tags": {"sim2real": CHECK},
    })
    assert (made["name"], made["status"]) == (twin, "CREATING"), (
        f"the same-VPC twin was accepted as {made['status']!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-eksr-")
    ctx.on_cleanup(_teardown(lambda: _remove_cluster(eks, name, 900.0),
                             "ResourceNotFoundException"))
    got = _refused(eks, {
        "name": name, "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": subnets, "securityGroupIds": [group_id]},
        "tags": {"sim2real": CHECK},
    })
    expected = ("InvalidParameterException",
                f"Security group(s) [{group_id}] are not (in/associated to) the same VPC as the "
                f"subnets. Please specify a security group that is associated with the VPC: "
                f"{network.vpc_id}")
    assert got == expected, f"CreateCluster with a group from another VPC answered {got!r}"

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

    _poll(lambda: _cluster_status(eks, twin) != "CREATING", "the same-VPC twin leaving CREATING",
          min(1200.0, _left(ctx, 1500.0) - 500.0))
    cluster = eks.describe_cluster(name=twin)["cluster"]
    config = cluster["resourcesVpcConfig"]
    seen = (cluster["status"], config["securityGroupIds"], config["vpcId"] == network.vpc_id)
    assert seen == ("ACTIVE", [local_id], True), (
        f"the same-VPC twin read back (status, groups, in the subnets' VPC) = {seen!r}"
    )

    _remove_cluster(eks, twin, min(900.0, _left(ctx, 1200.0) - 200.0))
    assert _cluster_status(eks, twin) is None, "the deleted same-VPC twin is still readable"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
