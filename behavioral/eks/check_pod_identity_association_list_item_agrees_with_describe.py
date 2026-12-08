"""pod-identity-association-list-item-agrees-with-describe."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pod-identity-association-list-item-agrees-with-describe"
GROUP = "relation"
SERVICES = ["eks"]

_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@-]+")

def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s):
    """A monotonic deadline ``cap_s`` away, never past what the runner has left for the check."""
    left = ctx.time_left()
    span = cap_s if left is None else max(30.0, min(cap_s, left - 60.0))
    return time.monotonic() + span


def _role(ctx, iam, prefix, principal):
    """A new role the given service principal may assume, deleted at the end."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": principal},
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
    assert _ROLE_ARN.fullmatch(arn), f"CreateRole returned a role ARN of unexpected shape: {arn!r}"
    return name, arn


def _cluster_role(ctx, iam):
    """The cluster service role, carrying the service's canonical cluster policy."""
    name, arn = _role(ctx, iam, "sim2real-eksctl-", "eks.amazonaws.com")
    policy = f"arn:{arn.split(':')[1]}:iam::aws:policy/AmazonEKSClusterPolicy"
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(
        _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy), "NoSuchEntity")
    )
    return arn


def _delete_cluster(ctx, eks, name):
    """Delete the cluster and wait until a read no longer finds it."""
    end = _deadline(ctx, 1500)
    delay = 1.0
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9:
                raise
            # an update still running on the cluster holds the delete until it ends
            time.sleep(min(5 * 2**attempt, 60))
    while True:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"cluster {name} still exists after its delete deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _active_cluster(ctx, eks, iam):
    """A new cluster in two zones of the run's network, with API access entries, once ACTIVE."""
    role_arn = _cluster_role(ctx, iam)
    net = ctx.network()
    zones = list(net.availability_zones)
    name = ctx.unique_name("sim2real-eks-")
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": [net.subnets[z] for z in zones[:2]]},
                accessConfig={"authenticationMode": "API"},
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnsupportedAvailabilityZoneException" and attempt < 9:
                valid = set(exc.response.get("validZones") or [])
                zones = [z for z in zones if z in valid]
                assert len(zones) >= 2, f"fewer than two network zones are valid for a cluster: {valid!r}"
            elif code == "InvalidParameterException" and attempt < 9:
                # a role made moments ago is not yet assumable by the service; IAM offers no signal
                time.sleep(min(2**attempt, 20))
            else:
                raise
    ctx.on_cleanup(lambda: _delete_cluster(ctx, eks, name))
    end = _deadline(ctx, 1500)
    delay = 1.0
    while True:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status == "ACTIVE":
            return name
        if status == "FAILED":
            raise AssertionError(f"cluster {name} reached FAILED instead of ACTIVE")
        if time.monotonic() > end:
            raise AssertionError(f"cluster {name} was still {status!r} at its deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


_ASSOCIATION_ID = re.compile(r"a-[0-9a-z]{17}")
_ASSOCIATION_ARN = re.compile(
    r"arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:podidentityassociation/[\w.-]+/a-[0-9a-z]{17}"
)


def _create_association(ctx, eks, cluster, service_account, role_arn):
    """Create one association and register its delete; returns its id."""
    for attempt in range(10):
        try:
            made = eks.create_pod_identity_association(
                clusterName=cluster,
                namespace="sim2real-apps",
                serviceAccount=service_account,
                roleArn=role_arn,
                tags={"sim2real": CHECK},
            )["association"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            # a role made moments ago is not yet readable by the service; IAM offers no signal
            time.sleep(min(2**attempt, 20))
    association_id = made["associationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: eks.delete_pod_identity_association(clusterName=cluster, associationId=association_id),
            "ResourceNotFoundException",
        )
    )
    assert _ASSOCIATION_ID.fullmatch(association_id), f"association id of unexpected shape: {association_id!r}"
    assert _ASSOCIATION_ARN.fullmatch(made["associationArn"]), (
        f"association ARN of unexpected shape: {made['associationArn']!r}"
    )
    return association_id


_SHARED_FIELDS = ("associationArn", "associationId", "clusterName", "namespace", "ownerArn", "serviceAccount")


def _listed(eks, cluster):
    pages = eks.get_paginator("list_pod_identity_associations").paginate(clusterName=cluster)
    return {a["associationId"]: a for page in pages for a in page["associations"]}


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """For each pod identity association, its ListPodIdentityAssociations item and its
    DescribePodIdentityAssociation output agree on every field the summary carries.
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    cluster = _active_cluster(ctx, eks, iam)
    _, role_arn = _role(ctx, iam, "sim2real-ekspod-", "pods.eks.amazonaws.com")
    accounts = {"sim2real-reader": None, "sim2real-writer": None}
    for service_account in accounts:
        accounts[service_account] = _create_association(ctx, eks, cluster, service_account, role_arn)

    end = _deadline(ctx, 120)
    while True:
        listed = _listed(eks, cluster)
        if set(accounts.values()) <= set(listed):
            break
        if time.monotonic() > end:
            raise AssertionError(f"the list never showed both associations; it holds {sorted(listed)!r}")
        time.sleep(2)

    for service_account, association_id in accounts.items():
        item = listed[association_id]
        described = eks.describe_pod_identity_association(
            clusterName=cluster, associationId=association_id
        )["association"]
        assert described["serviceAccount"] == service_account, (
            f"describe by id returned the association for {described['serviceAccount']!r}"
        )
        assert "ownerArn" not in described, f"an association no add-on made carries ownerArn: {described!r}"
        summary = {f: item.get(f) for f in _SHARED_FIELDS}
        detail = {f: described.get(f) for f in _SHARED_FIELDS}
        assert summary == detail, f"list item {summary!r} disagrees with describe {detail!r}"
        assert set(item) <= set(_SHARED_FIELDS), f"the list item carries fields beyond its summary: {sorted(item)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
