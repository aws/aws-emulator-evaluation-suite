"""update-addon-same-client-token-replays-one-update."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-addon-same-client-token-replays-one-update"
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



def _two_addon_versions(eks, k8s_version: str) -> tuple[str, str]:
    """``(older, default)``: a non-default version for the cluster's Kubernetes and the default one."""
    addons = eks.describe_addon_versions(addonName=_ADDON, kubernetesVersion=k8s_version)["addons"]
    assert len(addons) == 1, f"DescribeAddonVersions for {_ADDON} answered {len(addons)} add-ons"
    default, others = None, []
    for version in addons[0]["addonVersions"]:
        for compat in version.get("compatibilities", []):
            if compat.get("clusterVersion") != k8s_version:
                continue
            if compat.get("defaultVersion"):
                default = version["addonVersion"]
            else:
                others.append(version["addonVersion"])
    assert default, f"no default {_ADDON} version is listed for Kubernetes {k8s_version}"
    assert others, f"{_ADDON} lists only its default version for Kubernetes {k8s_version}"
    return sorted(others)[0], default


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


def _addon_update_ids(eks, cluster: str) -> set:
    ids: set = set()
    for page in eks.get_paginator("list_updates").paginate(name=cluster, addonName=_ADDON):
        ids.update(page["updateIds"])
    return ids


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateAddon sent twice with one clientRequestToken returns the same update id and starts one update:
    ListUpdates gains exactly that id, it ends Successful and the add-on runs the requested version.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateAddon.html
    """
    eks = ctx.client("eks")
    cluster, k8s_version = _active_cluster(ctx)
    older, target = _two_addon_versions(eks, k8s_version)

    eks.create_addon(clusterName=cluster, addonName=_ADDON, addonVersion=older,
                     clientRequestToken=str(uuid.uuid4()), tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _delete_addon(ctx, eks, cluster))
    installed = _poll(
        lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"],
        lambda a: a["status"] in ("ACTIVE", "DEGRADED", "CREATE_FAILED"),
        _budget(ctx, 600.0, 600.0),
        f"add-on {_ADDON} settling",
        3.0,
    )
    assert (installed["status"], installed["addonVersion"]) == ("ACTIVE", older), (
        f"add-on {_ADDON} settled as {(installed['status'], installed['addonVersion'])!r}"
    )
    before = _addon_update_ids(eks, cluster)

    request = {
        "clusterName": cluster,
        "addonName": _ADDON,
        "addonVersion": target,
        "clientRequestToken": str(uuid.uuid4()),
    }
    first = eks.update_addon(**request)["update"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", first["id"]), (
        f"UpdateAddon returned an update id of unexpected shape: {first['id']!r}"
    )
    assert first["type"] == "AddonUpdate", f"UpdateAddon answered update type {first['type']!r}"
    replay = eks.update_addon(**request)["update"]
    assert replay["id"] == first["id"], "the replayed UpdateAddon returned a different update id"
    assert replay["type"] == "AddonUpdate", f"the replay answered update type {replay['type']!r}"

    done = _poll(
        lambda: eks.describe_update(name=cluster, updateId=first["id"], addonName=_ADDON)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        _budget(ctx, 600.0, 400.0),
        f"update of add-on {_ADDON}",
        3.0,
    )
    assert done["status"] == "Successful", f"the add-on update ended {done['status']!r}: {done.get('errors')!r}"
    params = {p["type"]: p["value"] for p in done.get("params", [])}
    assert params.get("AddonVersion") == target, (
        f"DescribeUpdate params name version {params.get('AddonVersion')!r}, expected {target!r}"
    )

    started = _addon_update_ids(eks, cluster) - before
    assert started == {first["id"]}, (
        f"ListUpdates gained {len(started)} update(s) for the add-on, expected exactly the one returned"
    )
    now = eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"]
    assert (now["status"], now["addonVersion"]) == ("ACTIVE", target), (
        f"after the update the add-on is {(now['status'], now['addonVersion'])!r}, expected ('ACTIVE', {target!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
