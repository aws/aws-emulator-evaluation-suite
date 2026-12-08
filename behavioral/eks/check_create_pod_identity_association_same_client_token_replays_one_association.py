"""create-pod-identity-association-same-client-token-replays-one-association."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-pod-identity-association-same-client-token-replays-one-association"
GROUP = "idempotency"
SERVICES = ["eks"]

_NAMESPACE = "default"
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


def _budget(ctx, want: float, reserve: float = 30.0) -> float:
    """``want`` seconds, shortened to what the runner still allows minus ``reserve``."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(5.0, min(want, left - reserve))


def _poll(read, done, budget_s: float, what: str, interval_s: float = 2.0):
    """Read until ``done(value)`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(interval_s)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {result!r}")


def _mask_association_id(message: str) -> str:
    """The message with each association id replaced by a placeholder, so its template compares."""
    return re.sub(r"\ba-[0-9a-z]+\b", "<association-id>", message)


def _expect_refusal(got: tuple, want: tuple) -> None:
    """Assert the refusal's (code, masked message) equals the expected pair."""
    assert got == want, f"the same association under a new token answered {got!r}, expected {want!r}"


def _make_cluster_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eks-ctrl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "eks.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def drop_role() -> None:
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY),
                  "NoSuchEntity")()
        _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()

    ctx.on_cleanup(drop_role)
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(RoleName=name, PolicyArn=_CLUSTER_POLICY)
    return arn


def _remove_cluster(ctx, eks, ec2, name: str, subnet_ids: list) -> None:
    """Delete the cluster, wait until it is gone, then until its interfaces leave the subnets."""
    _teardown(lambda: eks.delete_cluster(name=name), "ResourceNotFoundException")()

    def gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, _budget(ctx, 1200.0, 60.0), f"deletion of cluster {name}", 5.0)

    def interfaces() -> list:
        return ec2.describe_network_interfaces(
            Filters=[
                {"Name": "subnet-id", "Values": subnet_ids},
                {"Name": "description", "Values": [f"Amazon EKS {name}"]},
            ]
        )["NetworkInterfaces"]

    _poll(interfaces, lambda found: not found, _budget(ctx, 600.0, 20.0),
          f"release of the network interfaces of cluster {name}", 5.0)


def _active_cluster(ctx) -> tuple[str, str]:
    """Create a cluster with no self-managed add-ons; return its name and Kubernetes version."""
    eks = ctx.client("eks")
    ec2 = ctx.client("ec2")
    role_arn = _make_cluster_role(ctx)
    net = ctx.network()
    subnet_ids = list(net.subnet_ids[:2])
    assert len(subnet_ids) == 2, f"the network offers fewer than two subnets: {subnet_ids!r}"
    name = ctx.unique_name("sim2real-eks-idem-")
    request = {
        "name": name,
        "roleArn": role_arn,
        "resourcesVpcConfig": {"subnetIds": subnet_ids},
        "accessConfig": {"authenticationMode": "API"},
        "bootstrapSelfManagedAddons": False,
        "tags": {"sim2real": CHECK},
    }
    # A role created moments ago may not be assumable yet: retry its first use, bounded.
    for attempt in range(10):
        try:
            created = eks.create_cluster(**request)["cluster"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _remove_cluster(ctx, eks, ec2, name, subnet_ids))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{ctx.region}:{ctx.account}:cluster/{re.escape(name)}", created["arn"]
    ), f"CreateCluster returned an ARN of unexpected shape: {created['arn']!r}"
    cluster = _poll(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        _budget(ctx, 1500.0, 900.0),
        f"cluster {name} settling",
        5.0,
    )
    assert cluster["status"] == "ACTIVE", f"cluster {name} settled as {cluster['status']!r}"
    return name, cluster["version"]



def _pod_role(ctx) -> str:
    """A role EKS Pod Identity may assume; it carries no permissions, as nothing assumes it here."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eks-pod-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "pods.eks.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    return arn


def _associations(eks, cluster: str, service_account: str) -> list:
    found: list = []
    pages = eks.get_paginator("list_pod_identity_associations").paginate(
        clusterName=cluster, namespace=_NAMESPACE, serviceAccount=service_account
    )
    for page in pages:
        found.extend(a["associationId"] for a in page["associations"])
    return found


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """CreatePodIdentityAssociation sent twice with one clientRequestToken returns the same association and
    creates one; the same request under a new token is refused with ResourceInUseException.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_CreatePodIdentityAssociation.html
    """
    eks = ctx.client("eks")
    role_arn = _pod_role(ctx)
    cluster, _ = _active_cluster(ctx)
    service_account = ctx.unique_name("sim2real-sa-")
    request = {
        "clusterName": cluster,
        "namespace": _NAMESPACE,
        "serviceAccount": service_account,
        "roleArn": role_arn,
        "clientRequestToken": str(uuid.uuid4()),
        "tags": {"sim2real": CHECK},
    }

    first = eks.create_pod_identity_association(**request)["association"]
    association_id = first["associationId"]
    ctx.on_cleanup(_teardown(
        lambda: eks.delete_pod_identity_association(clusterName=cluster, associationId=association_id),
        "ResourceNotFoundException",
    ))
    assert re.fullmatch(r"a-[0-9a-z]+", association_id), (
        f"CreatePodIdentityAssociation returned an id of unexpected shape: {association_id!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:eks:{ctx.region}:{ctx.account}:podidentityassociation/{re.escape(cluster)}/{association_id}",
        first["associationArn"],
    ), f"CreatePodIdentityAssociation returned an ARN of unexpected shape: {first['associationArn']!r}"

    replay = eks.create_pod_identity_association(**request)["association"]
    assert replay["associationId"] == association_id, (
        "the replayed CreatePodIdentityAssociation returned a different association id"
    )
    assert replay["createdAt"] == first["createdAt"], (
        f"the replay's createdAt {replay['createdAt']!r} differs from the first {first['createdAt']!r}"
    )

    fresh = dict(request, clientRequestToken=str(uuid.uuid4()))
    code, message = _refusal(lambda: eks.create_pod_identity_association(**fresh))
    _expect_refusal(
        (code, _mask_association_id(message)),
        ("ResourceInUseException", "Association already exists: <association-id>"),
    )

    listed = _poll(
        lambda: _associations(eks, cluster, service_account),
        bool,
        _budget(ctx, 60.0),
        f"service account {service_account} listing its association",
    )
    assert listed == [association_id], (
        f"ListPodIdentityAssociations lists {len(listed)} association(s), expected exactly the one created"
    )
    described = eks.describe_pod_identity_association(
        clusterName=cluster, associationId=association_id
    )["association"]
    assert (described["namespace"], described["serviceAccount"], described["roleArn"]) == (
        _NAMESPACE, service_account, role_arn
    ), "DescribePodIdentityAssociation does not hold the requested namespace, service account and role"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
