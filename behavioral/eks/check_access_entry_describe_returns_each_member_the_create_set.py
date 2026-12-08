"""access-entry-describe-returns-each-member-the-create-set."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-entry-describe-returns-each-member-the-create-set"
GROUP = "access-entries"
SERVICES = ["eks"]
_PREFIX = "sim2real-eks-aemem-"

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


def _active_cluster(ctx, eks, ec2, role_arn: str) -> str:
    """Create an API-authenticated cluster, register its delete, and wait until it is ACTIVE."""
    name = ctx.unique_name(_PREFIX)
    body = {
        "name": name,
        "roleArn": role_arn,
        "resourcesVpcConfig": {
            "subnetIds": _two_subnets(ctx, ec2),
            "endpointPublicAccess": True,
            "endpointPrivateAccess": False,
        },
        "accessConfig": {"authenticationMode": "API", "bootstrapClusterCreatorAdminPermissions": False},
        "tags": {"sim2real": CHECK},
    }
    pause = 2.0
    for attempt in range(10):
        try:
            eks.create_cluster(**body)
            break
        except ClientError as exc:
            # A role created moments ago may not yet be assumable by EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    ctx.on_cleanup(lambda n=name: _delete_cluster(ctx, eks, n))
    deadline = _until(ctx, 1500.0)
    pause = 2.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        if status == "FAILED":
            raise AssertionError(f"cluster {name} reached FAILED instead of ACTIVE")
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {name} still {status!r}, not ACTIVE, when time ran out")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _describe_entry(ctx, eks, cluster: str, principal: str) -> dict:
    """DescribeAccessEntry, polled through not-found until the new entry is readable."""
    deadline = _until(ctx, 60.0)
    pause = 1.0
    while True:
        try:
            return eks.describe_access_entry(clusterName=cluster, principalArn=principal)["accessEntry"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """An access entry created with groups, a username, a type and tags describes back with each
    member as given, lists under its cluster, and its tags read back by its ARN.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAccessEntry.html
    Reference: https://docs.aws.amazon.com/eks/latest/userguide/access-entries.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    principal_name, principal_arn = _role(ctx, iam, _PREFIX + "p-", "ec2.amazonaws.com")
    _, cluster_role = _role(
        ctx, iam, _PREFIX + "c-", "eks.amazonaws.com", ("AmazonEKSClusterPolicy",)
    )
    cluster = _active_cluster(ctx, eks, ec2, cluster_role)

    groups = ["sim2real-readers", "sim2real-auditors"]
    username = f"{principal_name}-user"
    entry_tags = {"sim2real": CHECK, "team": "fidelity"}
    created = eks.create_access_entry(
        clusterName=cluster,
        principalArn=principal_arn,
        kubernetesGroups=groups,
        username=username,
        type="STANDARD",
        tags=entry_tags,
    )["accessEntry"]
    ctx.on_cleanup(
        _gone(
            lambda: eks.delete_access_entry(clusterName=cluster, principalArn=principal_arn),
            "ResourceNotFoundException",
        )
    )
    entry_arn = created["accessEntryArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:access-entry/{re.escape(cluster)}"
        rf"/role/{ctx.account}/{re.escape(principal_name)}/[0-9a-z-]+",
        entry_arn,
    ), "CreateAccessEntry returned an accessEntryArn not of the access-entry/<cluster>/role/<account>/<role>/<id> shape"

    described = _describe_entry(ctx, eks, cluster, principal_arn)
    sent = {
        "clusterName": cluster,
        "principalArn": principal_arn,
        "kubernetesGroups": groups,
        "username": username,
        "type": "STANDARD",
        "tags": entry_tags,
    }
    for member, value in sent.items():
        assert described.get(member) == value, (
            f"DescribeAccessEntry {member} is {described.get(member)!r}; the create set {value!r}"
        )
    assert described["accessEntryArn"] == entry_arn, (
        "DescribeAccessEntry names a different accessEntryArn than CreateAccessEntry returned"
    )

    listed = []
    for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster):
        listed.extend(page["accessEntries"])
    assert listed.count(principal_arn) == 1, (
        f"ListAccessEntries shows the principal {listed.count(principal_arn)} times, expected once"
    )

    read_tags = eks.list_tags_for_resource(resourceArn=entry_arn)["tags"]
    assert read_tags == entry_tags, (
        f"ListTagsForResource on the access entry returned {read_tags!r}; the create set {entry_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
