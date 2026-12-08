"""update-pod-identity-association-replayed-token-returns-the-first-result."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-pod-identity-association-replayed-token-returns-the-first-result"
GROUP = "pod-identity"
SERVICES = ["eks"]
_PREFIX = "sim2real-eks-pirt-"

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
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": ["sts:AssumeRole", "sts:TagSession"]}],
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



def _with_new_role(fn):
    """Call fn(), retrying while a role created moments ago is not yet trusted by EKS."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable: the retry loop either returns or raises")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """UpdatePodIdentityAssociation repeated with the same clientRequestToken and parameters
    returns the first call's association unchanged and applies no second update.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdatePodIdentityAssociation.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    _, first_role = _role(ctx, iam, _PREFIX + "r1-", "pods.eks.amazonaws.com")
    _, second_role = _role(ctx, iam, _PREFIX + "r2-", "pods.eks.amazonaws.com")
    _, cluster_role = _role(ctx, iam, _PREFIX + "c-", "eks.amazonaws.com", ("AmazonEKSClusterPolicy",))
    cluster = _active_cluster(ctx, eks, ec2, cluster_role)

    created = _with_new_role(
        lambda: eks.create_pod_identity_association(
            clusterName=cluster,
            namespace="sim2real-apps",
            serviceAccount="sim2real-worker",
            roleArn=first_role,
            tags={"sim2real": CHECK},
        )["association"]
    )
    assoc_id = created["associationId"]
    ctx.on_cleanup(
        _gone(
            lambda: eks.delete_pod_identity_association(clusterName=cluster, associationId=assoc_id),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(r"a-[0-9a-z]+", assoc_id), "associationId is not of the a-<id> shape"
    assert created["roleArn"] == first_role, "the new association does not carry the role it was given"

    request = {
        "clusterName": cluster,
        "associationId": assoc_id,
        "roleArn": second_role,
        "clientRequestToken": str(uuid.uuid4()),
    }
    updated = _with_new_role(lambda: eks.update_pod_identity_association(**request)["association"])
    assert updated["roleArn"] == second_role, "the update did not move the association to the second role"

    replayed = eks.update_pod_identity_association(**request)["association"]
    differs = sorted(k for k in set(updated) | set(replayed) if updated.get(k) != replayed.get(k))
    assert not differs, f"the replayed update returned an association differing from the first in {differs!r}"

    current = eks.describe_pod_identity_association(clusterName=cluster, associationId=assoc_id)["association"]
    assert current["roleArn"] == second_role, "DescribePodIdentityAssociation does not show the updated role"
    assert current["modifiedAt"] == updated["modifiedAt"], (
        f"modifiedAt moved from {updated['modifiedAt']!r} to {current['modifiedAt']!r}: the replay applied again"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
