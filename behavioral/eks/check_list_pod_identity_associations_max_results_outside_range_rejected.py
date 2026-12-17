"""list-pod-identity-associations-max-results-outside-range-rejected."""
from __future__ import annotations

import json
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-pod-identity-associations-max-results-outside-range-rejected"
GROUP = "pod-identity"
SERVICES = ["eks"]
_TAG = {"sim2real": CHECK}
_NAMESPACE = "sim2real-paging"
_ACCOUNTS = ("sim2real-alpha", "sim2real-bravo")
_RANGE_MESSAGE = "maxResults must be a number between 1 and 100."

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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _role(ctx, iam, tag: str, principal: str, actions: list[str], managed: str | None = None) -> str:
    """A tagged role ``principal`` may assume with ``actions``; its delete is registered at once."""
    name = ctx.unique_name(f"sim2real-eks-lpmr-{tag}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": principal}, "Action": actions}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def remove() -> None:
        for policy in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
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
    """Create a small cluster and wait until it is ACTIVE; its delete-and-wait is registered."""
    name = ctx.unique_name("sim2real-eks-lpmr-")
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


def _associate(ctx, eks, cluster: str, account: str, role_arn: str) -> str:
    """Bind ``account`` in the paging namespace to the role; retried while the role propagates."""
    pause = 2.0
    for attempt in range(1, 11):
        try:
            made = eks.create_pod_identity_association(
                clusterName=cluster,
                namespace=_NAMESPACE,
                serviceAccount=account,
                roleArn=role_arn,
                tags=dict(_TAG),
            )["association"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 10:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    assoc = made["associationId"]
    ctx.on_cleanup(
        _teardown(
            lambda a=assoc: eks.delete_pod_identity_association(clusterName=cluster, associationId=a),
            "ResourceNotFoundException",
        )
    )
    return assoc


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
)
def run(ctx) -> None:
    """ListPodIdentityAssociations pages with maxResults 1 and returns everything at 100, but refuses
    0 and 101 as outside its 1-100 range, so a page size is bounded on both sides.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_ListPodIdentityAssociations.html
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    eks = ctx.client("eks")
    # The SDK would refuse maxResults=0 before sending it; this client lets the service decide.
    raw = ctx.client("eks", config=Config(parameter_validation=False))

    pod_role = _role(ctx, iam, "pod", "pods.eks.amazonaws.com", ["sts:AssumeRole", "sts:TagSession"])
    cluster_role = _role(ctx, iam, "cp", "eks.amazonaws.com", ["sts:AssumeRole"], "AmazonEKSClusterPolicy")
    cluster = _cluster(ctx, eks, ec2, cluster_role)
    made = {_associate(ctx, eks, cluster, sa, pod_role) for sa in _ACCOUNTS}

    def listing(size: int, token: str | None = None) -> dict:
        args = {"clusterName": cluster, "namespace": _NAMESPACE, "maxResults": size}
        if token:
            args["nextToken"] = token
        return raw.list_pod_identity_associations(**args)

    deadline = _deadline(ctx, 120.0)
    while True:
        full = listing(100)
        seen = {a["associationId"] for a in full["associations"]}
        if seen == made:
            break
        assert time.monotonic() < deadline, f"maxResults=100 listed {len(seen)} of the 2 associations"
        time.sleep(2.0)
    assert full.get("nextToken") is None, "maxResults=100 over two associations still returned a nextToken"

    first = listing(1)
    assert len(first["associations"]) == 1, f"maxResults=1 returned {len(first['associations'])} associations"
    assert first.get("nextToken"), "maxResults=1 over two associations returned no nextToken"
    rest = listing(1, first["nextToken"])
    paged = [a["associationId"] for a in first["associations"] + rest["associations"]]
    assert sorted(paged) == sorted(made), f"two pages of one listed {len(paged)} ids, not the two created"

    for size in (0, 101):
        got = _refusal(lambda s=size: listing(s))
        assert got == ("InvalidParameterException", _RANGE_MESSAGE), f"maxResults={size} was refused with {got!r}"

    after = {a["associationId"] for a in listing(100)["associations"]}
    assert after == made, f"after the refusals maxResults=100 lists {len(after)} associations, not the two"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
