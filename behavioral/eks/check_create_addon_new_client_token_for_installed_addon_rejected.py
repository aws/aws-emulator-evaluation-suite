"""create-addon-new-client-token-for-installed-addon-rejected."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-addon-new-client-token-for-installed-addon-rejected"
GROUP = "idempotency"
SERVICES = ["eks"]

_ADDON = "kube-proxy"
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


def _default_addon_version(eks, k8s_version: str) -> str:
    addons = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s_version)["addons"]
    assert len(addons) == 1, f"DescribeAddonVersions for {_ADDON} answered {len(addons)} add-ons"
    for version in addons[0]["addonVersions"]:
        for compat in version.get("compatibilities", []):
            if compat.get("clusterVersion") == k8s_version and compat.get("defaultVersion"):
                return version["addonVersion"]
    raise AssertionError(f"no default {_ADDON} version is listed for Kubernetes {k8s_version}")


def _delete_addon(ctx, eks, cluster: str) -> None:
    _teardown(lambda: eks.delete_addon(clusterName=cluster, addonName=_ADDON),
              "ResourceNotFoundException")()

    def gone() -> bool:
        try:
            eks.describe_addon(clusterName=cluster, addonName=_ADDON)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, _budget(ctx, 600.0, 120.0), f"deletion of add-on {_ADDON}", 3.0)


def _addon_names(eks, cluster: str) -> list:
    names: list = []
    for page in eks.get_paginator("list_addons").paginate(clusterName=cluster):
        names.extend(page["addons"])
    return names


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """CreateAddon for an installed add-on under a new clientRequestToken is refused with
    ResourceInUseException, "Addon already exists.", while a replay under the first token returns
    the same add-on; one add-on stays installed, with its first createdAt.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_CreateAddon.html
    """
    eks = ctx.client("eks")
    cluster, k8s_version = _active_cluster(ctx)
    version = _default_addon_version(eks, k8s_version)
    token = str(uuid.uuid4())
    request = {
        "clusterName": cluster,
        "addonName": _ADDON,
        "addonVersion": version,
        "clientRequestToken": token,
        "tags": {"sim2real": CHECK},
    }

    first = eks.create_addon(**request)["addon"]
    ctx.on_cleanup(lambda: _delete_addon(ctx, eks, cluster))
    arn_shape = rf"arn:aws[a-z-]*:eks:{ctx.region}:{ctx.account}:addon/{re.escape(cluster)}/{_ADDON}/[0-9a-f-]+"
    assert re.fullmatch(arn_shape, first["addonArn"]), (
        f"CreateAddon returned an addonArn of unexpected shape: {first['addonArn']!r}"
    )
    assert first["addonVersion"] == version, (
        f"CreateAddon answered version {first['addonVersion']!r}, expected {version!r}"
    )

    replay = eks.create_addon(**request)["addon"]
    assert replay["addonArn"] == first["addonArn"], (
        "the replayed CreateAddon named a different add-on; its ARN has the add-on shape: "
        f"{bool(re.fullmatch(arn_shape, replay['addonArn']))}"
    )
    assert replay["createdAt"] == first["createdAt"], (
        f"the replay's createdAt {replay['createdAt']!r} differs from the first {first['createdAt']!r}"
    )
    assert (replay["addonName"], replay["addonVersion"]) == (_ADDON, version), (
        f"the replay answered {(replay['addonName'], replay['addonVersion'])!r}"
    )

    fresh = dict(request, clientRequestToken=str(uuid.uuid4()))
    assert _refusal(lambda: eks.create_addon(**fresh)) == (
        "ResourceInUseException",
        "Addon already exists.",
    ), "the same CreateAddon under a new token was not refused as an existing add-on"

    settled = _poll(
        lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"],
        lambda a: a["status"] in ("ACTIVE", "DEGRADED", "CREATE_FAILED"),
        _budget(ctx, 600.0, 600.0),
        f"add-on {_ADDON} settling",
        3.0,
    )
    assert settled["addonArn"] == first["addonArn"], "DescribeAddon names a different add-on"
    assert settled["createdAt"] == first["createdAt"], (
        f"DescribeAddon createdAt {settled['createdAt']!r} differs from {first['createdAt']!r}"
    )
    assert settled["status"] == "ACTIVE", f"add-on {_ADDON} settled as {settled['status']!r}"
    names = _addon_names(eks, cluster)
    assert names == [_ADDON], f"ListAddons lists {names!r}, expected the one add-on [{_ADDON!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
