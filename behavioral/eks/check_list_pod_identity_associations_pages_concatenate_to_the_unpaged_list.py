"""list-pod-identity-associations-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pod-identity-associations-pages-concatenate-to-the-unpaged-list"
GROUP = "pod-identity"
SERVICES = ["eks"]
_PREFIX = "sim2real-eks-pipg-"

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



def _associate(eks, cluster: str, account_name: str, role_arn: str) -> dict:
    """Create one pod identity association, retrying while the new role's trust propagates."""
    pause = 2.0
    for attempt in range(10):
        try:
            return eks.create_pod_identity_association(
                clusterName=cluster,
                namespace="sim2real-apps",
                serviceAccount=account_name,
                roleArn=role_arn,
                tags={"sim2real": CHECK},
            )["association"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable: the create loop either returns or raises")


def _unpaged(ctx, eks, cluster: str, expected: set[str]) -> list[dict]:
    """One unpaged ListPodIdentityAssociations, polled until every added association is listed."""
    deadline = _until(ctx, 60.0)
    pause = 1.0
    while True:
        page = eks.list_pod_identity_associations(clusterName=cluster, maxResults=100)
        assert "nextToken" not in page, "an unpaged list of a few associations still returned a nextToken"
        listed = page["associations"]
        if expected <= {a["associationId"] for a in listed}:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError("ListPodIdentityAssociations did not list every added association in time")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """ListPodIdentityAssociations pages of one association concatenate to the unpaged list,
    each summary identical in both views and no association returned twice.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_ListPodIdentityAssociations.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")

    _, pod_role = _role(ctx, iam, _PREFIX + "r-", "pods.eks.amazonaws.com")
    _, cluster_role = _role(ctx, iam, _PREFIX + "c-", "eks.amazonaws.com", ("AmazonEKSClusterPolicy",))
    cluster = _active_cluster(ctx, eks, ec2, cluster_role)

    own: set[str] = set()
    for i in range(3):
        assoc = _associate(eks, cluster, f"sim2real-sa-{i}", pod_role)
        assoc_id = assoc["associationId"]
        ctx.on_cleanup(
            _gone(
                lambda a=assoc_id: eks.delete_pod_identity_association(clusterName=cluster, associationId=a),
                "ResourceNotFoundException",
            )
        )
        assert re.fullmatch(r"a-[0-9a-z]+", assoc_id), "associationId is not of the a-<id> shape"
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:eks:{re.escape(ctx.region)}:{ctx.account}:podidentityassociation/"
            rf"{re.escape(cluster)}/{re.escape(assoc_id)}",
            assoc["associationArn"],
        ), "associationArn is not of the podidentityassociation/<cluster>/<id> shape"
        own.add(assoc_id)

    unpaged = _unpaged(ctx, eks, cluster, own)
    pages: list[list[dict]] = []
    token = None
    for _ in range(20):
        kwargs = {"clusterName": cluster, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = eks.list_pod_identity_associations(**kwargs)
        pages.append(page["associations"])
        token = page.get("nextToken")
        if not token:
            break
    assert not token, "ListPodIdentityAssociations at maxResults=1 still issued a nextToken after 20 pages"
    oversized = [len(p) for p in pages if len(p) > 1]
    assert not oversized, f"maxResults=1 pages held {oversized!r} associations"

    walked = [a for page in pages for a in page]
    walked_ids = [a["associationId"] for a in walked]
    assert len(walked_ids) == len(set(walked_ids)), (
        f"the paged walk returned {len(walked_ids) - len(set(walked_ids))} association(s) twice"
    )
    by_id = {a["associationId"]: a for a in unpaged}
    assert sorted(walked_ids) == sorted(by_id), (
        f"the paged walk returned {len(walked_ids)} associations and the unpaged list {len(by_id)}"
    )
    assert own <= set(walked_ids), f"{len(own - set(walked_ids))} added association(s) missing from the walk"
    for summary in walked:
        assert summary == by_id[summary["associationId"]], (
            f"a paged summary differs from its unpaged summary in "
            f"{sorted(k for k in set(summary) | set(by_id[summary['associationId']]) if summary.get(k) != by_id[summary['associationId']].get(k))!r}"
        )
    accounts = sorted(a["serviceAccount"] for a in walked if a["associationId"] in own)
    assert accounts == ["sim2real-sa-0", "sim2real-sa-1", "sim2real-sa-2"], (
        f"the walk lists service accounts {accounts!r} for the added associations"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
