"""update-access-entry-repeated-token-restamps-the-entry."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-access-entry-repeated-token-restamps-the-entry"
GROUP = "access-entries"
SERVICES = ["eks"]
_TAG = {"sim2real": CHECK}

# Availability Zone ids that cannot hold EKS control-plane subnets (EKS network requirements).
_UNSUPPORTED_ZONE_IDS = {"use1-az3", "usw1-az2", "cac1-az3"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, wanted_s: float) -> float:
    """A monotonic instant ``wanted_s`` ahead, pulled in to leave a margin of the runner's time."""
    left = ctx.time_left()
    if left is not None:
        wanted_s = max(0.0, min(wanted_s, left - 60.0))
    return time.monotonic() + wanted_s


def _make_role(ctx, iam, tag: str, principal: str, managed: str | None = None) -> str:
    """Create a tagged role that ``principal`` may assume; its delete is registered at once."""
    name = ctx.unique_name(f"sim2real-eks-aeit-{tag}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def remove() -> None:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        for policy in attached:
            iam.detach_role_policy(RoleName=name, PolicyArn=policy["PolicyArn"])
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_teardown(remove, "NoSuchEntity"))
    if managed:
        partition = arn.split(":")[1]
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:{partition}:iam::aws:policy/{managed}")
    return arn


def _subnets(ctx, ec2) -> list[str]:
    """Two subnets of the run's network, in different zones that accept EKS control planes."""
    net = ctx.network()
    described = ec2.describe_availability_zones(ZoneNames=list(net.availability_zones))
    ids = {z["ZoneName"]: z["ZoneId"] for z in described["AvailabilityZones"]}
    usable = [net.subnets[z] for z in net.availability_zones if ids.get(z) not in _UNSUPPORTED_ZONE_IDS]
    assert len(usable) >= 2, f"the network offers {len(usable)} EKS-capable zones, two are needed: {ids!r}"
    return usable[:2]


def _status(eks, name: str) -> str | None:
    """The cluster's status, or None once DescribeCluster no longer finds it."""
    try:
        return eks.describe_cluster(name=name)["cluster"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _drop_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster after it settles out of CREATING, then wait until it is gone."""
    deadline = _deadline(ctx, 1700.0)
    pause = 2.0
    while (status := _status(eks, name)) in ("CREATING", "UPDATING"):
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} stayed {status!r}; its delete was never sent")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    if status is None:
        return
    if status != "DELETING":
        _teardown(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()
    pause = 2.0
    while (status := _status(eks, name)) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} is still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(ctx, eks, ec2, role_arn: str) -> str:
    """Create a cluster that authenticates through access entries and wait until it is ACTIVE."""
    name = ctx.unique_name("sim2real-eks-aeit-")
    request = {
        "name": name,
        "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": _subnets(ctx, ec2), "endpointPublicAccess": True},
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": False},
        "tags": dict(_TAG),
    }
    pause = 2.0
    for attempt in range(1, 11):
        try:
            eks.create_cluster(**request)
            break
        except ClientError as exc:
            # A just-created cluster role can be refused until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 10:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=name: _drop_cluster(ctx, eks, n))
    deadline = _deadline(ctx, 1500.0)
    pause = 2.0
    while (status := _status(eks, name)) != "ACTIVE":
        assert status not in ("FAILED", None), f"cluster {name} went to {status!r} instead of ACTIVE"
        assert time.monotonic() < deadline, f"cluster {name} still {status!r} when its wait ran out"
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)
    return name


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """UpdateAccessEntry sent again with the same clientRequestToken and parameters is applied again:
    it answers and stores a later modifiedAt, keeping the groups and the creation time.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateAccessEntry.html
    Reference: https://docs.aws.amazon.com/eks/latest/userguide/updating-access-entries.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    cluster_role = _make_role(ctx, iam, "cp", "eks.amazonaws.com", "AmazonEKSClusterPolicy")
    principal = _make_role(ctx, iam, "pr", "ec2.amazonaws.com")
    cluster = _cluster(ctx, eks, ec2, cluster_role)

    created = eks.create_access_entry(
        clusterName=cluster,
        principalArn=principal,
        kubernetesGroups=["sim2real-readers"],
        type="STANDARD",
        tags=dict(_TAG),
    )["accessEntry"]
    ctx.on_cleanup(
        _teardown(
            lambda: eks.delete_access_entry(clusterName=cluster, principalArn=principal),
            "ResourceNotFoundException",
        )
    )
    assert created["principalArn"] == principal, f"created entry names {created['principalArn']!r}"
    assert created["kubernetesGroups"] == ["sim2real-readers"], (
        f"created entry groups are {created['kubernetesGroups']!r}, expected ['sim2real-readers']"
    )

    update = {
        "clusterName": cluster,
        "principalArn": principal,
        "kubernetesGroups": ["sim2real-writers", "sim2real-auditors"],
        "clientRequestToken": str(uuid.uuid4()),
    }
    first = eks.update_access_entry(**update)["accessEntry"]
    assert sorted(first["kubernetesGroups"]) == ["sim2real-auditors", "sim2real-writers"], (
        f"the update answered groups {first['kubernetesGroups']!r}"
    )
    assert first["modifiedAt"] >= created["createdAt"], (
        f"modifiedAt {first['modifiedAt']!r} precedes createdAt {created['createdAt']!r}"
    )

    second = eks.update_access_entry(**update)["accessEntry"]
    assert sorted(second["kubernetesGroups"]) == sorted(first["kubernetesGroups"]), (
        f"the repeated update answered groups {second['kubernetesGroups']!r}"
    )
    assert second["createdAt"] == created["createdAt"], (
        f"the repeated update answered createdAt {second['createdAt']!r}, not {created['createdAt']!r}"
    )
    assert second["modifiedAt"] > first["modifiedAt"], (
        f"the repeated update answered modifiedAt {second['modifiedAt']!r}; the first was {first['modifiedAt']!r}"
    )

    deadline = _deadline(ctx, 120.0)
    while True:
        stored = eks.describe_access_entry(clusterName=cluster, principalArn=principal)["accessEntry"]
        if stored["modifiedAt"] == second["modifiedAt"]:
            break
        assert time.monotonic() < deadline, (
            f"DescribeAccessEntry shows modifiedAt {stored['modifiedAt']!r}, "
            f"not the repeated update's {second['modifiedAt']!r}"
        )
        time.sleep(2.0)
    assert sorted(stored["kubernetesGroups"]) == ["sim2real-auditors", "sim2real-writers"], (
        f"DescribeAccessEntry shows groups {stored['kubernetesGroups']!r} after the two updates"
    )
    assert re.fullmatch(rf"arn:aws[a-z-]*:eks:{ctx.region}:{ctx.account}:access-entry/{cluster}/role/.+",
                        stored["accessEntryArn"]), "the access entry ARN is not of the access-entry form"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
