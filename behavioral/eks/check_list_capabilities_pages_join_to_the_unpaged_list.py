"""list-capabilities-pages-join-to-the-unpaged-list."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-capabilities-pages-join-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["eks"]

_CAPABILITY_ARN = re.compile(r"arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:capability/[\w.-]+/[\w.-]+/.+")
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


def _capability_status(eks, cluster, name):
    """The capability's status, or None once a read no longer finds it."""
    try:
        return eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _remove_capability(ctx, eks, cluster, name):
    """Delete the capability once it is settled, and wait until a read no longer finds it."""
    end = _deadline(ctx, 900)
    delay = 1.0
    while _capability_status(eks, cluster, name) in ("CREATING", "UPDATING"):
        if time.monotonic() > end:
            raise AssertionError(f"capability {name} never settled before its delete")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    try:
        eks.delete_capability(clusterName=cluster, capabilityName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    while _capability_status(eks, cluster, name) is not None:
        if time.monotonic() > end:
            raise AssertionError(f"capability {name} still exists after its delete deadline")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _create_capability(ctx, eks, cluster, kind, role_arn):
    """Create a capability of ``kind`` and register its removal; returns its name and ARN."""
    name = ctx.unique_name(f"sim2real-{kind.lower()}-")
    for attempt in range(10):
        try:
            created = eks.create_capability(
                clusterName=cluster,
                capabilityName=name,
                type=kind,
                roleArn=role_arn,
                deletePropagationPolicy="RETAIN",
                clientRequestToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )["capability"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            # a role made moments ago is not yet assumable by the service; IAM offers no signal
            time.sleep(min(2**attempt, 20))
    ctx.on_cleanup(lambda: _remove_capability(ctx, eks, cluster, name))
    assert _CAPABILITY_ARN.fullmatch(created["arn"]), (
        f"CreateCapability returned an ARN of unexpected shape: {created['arn']!r}"
    )
    return name, created["arn"]


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """ListCapabilities paged one item at a time returns pages whose concatenation equals the unpaged
    list of the cluster's capabilities, with no capability twice.
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    cluster = _active_cluster(ctx, eks, iam)
    _, role_arn = _role(ctx, iam, "sim2real-ekscap-", "capabilities.eks.amazonaws.com")
    own = dict(_create_capability(ctx, eks, cluster, kind, role_arn) for kind in ("KRO", "ACK"))

    end = _deadline(ctx, 120)
    while True:
        unpaged = {
            c["capabilityName"]: c["arn"]
            for page in eks.get_paginator("list_capabilities").paginate(clusterName=cluster)
            for c in page["capabilities"]
            if c["capabilityName"] in own
        }
        if unpaged == own:
            break
        if time.monotonic() > end:
            raise AssertionError(f"the unpaged list never held both capabilities: {unpaged!r}")
        time.sleep(2)

    pages = []
    token = None
    for _ in range(10):
        request = {"clusterName": cluster, "maxResults": 1}
        if token:
            request["nextToken"] = token
        page = eks.list_capabilities(**request)
        pages.append([(c["capabilityName"], c["arn"]) for c in page["capabilities"]])
        token = page.get("nextToken")
        if not token:
            break
    assert not token, f"paging did not end within 10 pages: {pages!r}"
    assert all(len(p) <= 1 for p in pages), f"a page held more than maxResults=1 items: {pages!r}"
    joined = [entry for p in pages for entry in p if entry[0] in own]
    names = [n for n, _ in joined]
    assert len(names) == len(set(names)), f"a capability appeared on two pages: {pages!r}"
    assert dict(joined) == unpaged, f"the pages joined to {joined!r}, the unpaged list is {unpaged!r}"
    assert len(pages) >= 2, f"two capabilities at one per page came back as {len(pages)} page(s): {pages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
