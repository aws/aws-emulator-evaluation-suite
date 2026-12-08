"""create-cluster-replayed-client-request-token-rejected-as-name-in-use."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-cluster-replayed-client-request-token-rejected-as-name-in-use"
GROUP = "cluster-lifecycle"
SERVICES = ["eks"]
_PREFIX = "sim2real-eks-ccrt-"

# Zone ids EKS refuses for cluster subnets (EKS User Guide, network requirements).
_NO_EKS_ZONE_IDS = frozenset({"use1-az3", "usw1-az2", "cac1-az3"})


def _until(ctx, cap_s: float) -> float:
    """A monotonic deadline cap_s away, or sooner when the runner has less time left."""
    left = ctx.time_left()
    span = cap_s if left is None else max(0.0, min(cap_s, left - 45.0))
    return time.monotonic() + span


def _gone(undo, *codes: str):
    """A cleanup running undo(); only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _role(ctx, iam, prefix: str, service: str, managed: tuple[str, ...] = ()) -> tuple[str, str]:
    """A tagged role trusted by ``service``, deleted (after detaching) at cleanup."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop() -> None:
        for pol in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=pol["PolicyArn"])
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_gone(drop, "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for role {name!r}"
    )
    partition = arn.split(":")[1]
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:{partition}:iam::aws:policy/{policy}")
    return name, arn


def _two_subnets(ctx, ec2) -> list[str]:
    """Two shared-network subnets in distinct zones EKS accepts."""
    net = ctx.network()
    zones = ec2.describe_availability_zones(ZoneNames=list(net.availability_zones))["AvailabilityZones"]
    zone_id = {z["ZoneName"]: z["ZoneId"] for z in zones}
    picked = [net.subnets[z] for z in net.availability_zones if zone_id.get(z, "") not in _NO_EKS_ZONE_IDS]
    assert len(picked) >= 2, f"need subnets in two EKS-supported zones, found {len(picked)}: {zone_id!r}"
    return picked[:2]


def _delete_cluster(ctx, eks, name: str) -> None:
    """Delete cluster ``name`` once it has left CREATING, then wait until it is gone."""
    deadline = _until(ctx, 1700.0)
    pause = 2.0
    while True:
        try:
            status = eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status not in ("CREATING", "UPDATING"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r}; it was not deleted")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    if status != "DELETING":
        _gone(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()
    pause = 2.0
    while True:
        try:
            status = eks.describe_cluster(name=name)["cluster"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _listed(eks, name: str) -> int:
    """How many times ListClusters names ``name``, across every page."""
    count = 0
    for page in eks.get_paginator("list_clusters").paginate():
        count += page["clusters"].count(name)
    return count


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """CreateCluster repeated with the same clientRequestToken and an identical body is refused as
    a name already in use, and the first cluster stays the only one, unchanged.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateCluster.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    _, cluster_role = _role(ctx, iam, _PREFIX + "c-", "eks.amazonaws.com", ("AmazonEKSClusterPolicy",))
    name = ctx.unique_name(_PREFIX)
    body = {
        "name": name,
        "roleArn": cluster_role,
        "resourcesVpcConfig": {
            "subnetIds": _two_subnets(ctx, ec2),
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        },
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": False},
        "tags": {"sim2real": CHECK},
        "clientRequestToken": str(uuid.uuid4()),
    }
    first = None
    pause = 2.0
    for attempt in range(10):
        try:
            first = eks.create_cluster(**body)["cluster"]
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=name: _delete_cluster(ctx, eks, n))
    assert first is not None, "CreateCluster neither succeeded nor raised"
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}", first["arn"]
    ), "CreateCluster returned an arn not of the cluster/<name> shape"
    assert first["status"] in ("CREATING", "ACTIVE"), f"a new cluster started in {first['status']!r}"

    code, message = _refusal(lambda: eks.create_cluster(**body))
    assert code == "ResourceInUseException", (
        f"replaying CreateCluster with the same clientRequestToken and body was answered {code!r}"
    )
    assert message.replace(name, "<name>") == "Cluster already exists with name: <name>", (
        f"the replay refusal message, cluster name masked, reads {message.replace(name, '<name>')!r}"
    )

    now = eks.describe_cluster(name=name)["cluster"]
    assert now["arn"] == first["arn"], "the cluster's arn changed after the replayed create"
    assert now["createdAt"] == first["createdAt"], (
        f"createdAt moved from {first['createdAt']!r} to {now['createdAt']!r} after the replayed create"
    )
    assert now["tags"] == {"sim2real": CHECK}, f"the cluster carries tags {now['tags']!r} after the replay"
    count = _listed(eks, name)
    assert count == 1, f"ListClusters names the cluster {count} times after the replayed create, expected once"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
