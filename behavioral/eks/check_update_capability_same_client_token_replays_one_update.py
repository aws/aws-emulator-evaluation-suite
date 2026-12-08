"""update-capability-same-client-token-replays-one-update."""

from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-capability-same-client-token-replays-one-update"
GROUP = "idempotency"
SERVICES = ["eks"]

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



def _capability_role(ctx) -> str:
    """A role an EKS capability may assume; the resource-graph capability needs no AWS permissions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-eks-cap-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "capabilities.eks.amazonaws.com"},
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


def _delete_capability(ctx, eks, cluster: str, name: str) -> None:
    _teardown(lambda: eks.delete_capability(clusterName=cluster, capabilityName=name),
              "ResourceNotFoundException")()

    def gone() -> bool:
        try:
            eks.describe_capability(clusterName=cluster, capabilityName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(gone, bool, _budget(ctx, 900.0, 300.0), f"deletion of capability {name}", 5.0)


def _capability_update_ids(eks, cluster: str, name: str) -> set:
    ids: set = set()
    for page in eks.get_paginator("list_updates").paginate(name=cluster, capabilityName=name):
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
    """UpdateCapability sent twice with one clientRequestToken returns the same update id and starts one
    update: ListUpdates gains exactly that id, it ends Successful and the capability holds the new role.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateCapability.html
    """
    eks = ctx.client("eks")
    first_role = _capability_role(ctx)
    second_role = _capability_role(ctx)
    cluster, _ = _active_cluster(ctx)
    name = ctx.unique_name("sim2real-kro-")

    for attempt in range(10):
        try:
            eks.create_capability(
                clusterName=cluster,
                capabilityName=name,
                type="KRO",
                roleArn=first_role,
                deletePropagationPolicy="RETAIN",
                clientRequestToken=str(uuid.uuid4()),
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # The role was created moments ago; its trust may not be visible to EKS yet.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(lambda: _delete_capability(ctx, eks, cluster, name))
    active = _poll(
        lambda: eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"],
        lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED", "DEGRADED"),
        _budget(ctx, 900.0, 600.0),
        f"capability {name} settling",
        5.0,
    )
    assert (active["status"], active["roleArn"]) == ("ACTIVE", first_role), (
        f"capability {name} settled as {active['status']!r} with the first role: {active['roleArn'] == first_role}"
    )
    before = _capability_update_ids(eks, cluster, name)

    request = {
        "clusterName": cluster,
        "capabilityName": name,
        "roleArn": second_role,
        "clientRequestToken": str(uuid.uuid4()),
    }
    first = eks.update_capability(**request)["update"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", first["id"]), (
        f"UpdateCapability returned an update id of unexpected shape: {first['id']!r}"
    )
    replay = eks.update_capability(**request)["update"]
    assert replay["id"] == first["id"], "the replayed UpdateCapability returned a different update id"
    assert replay["type"] == first["type"], (
        f"the replay answered update type {replay['type']!r}, the first {first['type']!r}"
    )

    done = _poll(
        lambda: eks.describe_update(name=cluster, updateId=first["id"], capabilityName=name)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        _budget(ctx, 900.0, 400.0),
        f"update of capability {name}",
        5.0,
    )
    assert done["status"] == "Successful", f"the capability update ended {done['status']!r}: {done.get('errors')!r}"

    started = _capability_update_ids(eks, cluster, name) - before
    assert started == {first["id"]}, (
        f"ListUpdates gained {len(started)} update(s) for the capability, expected exactly the one returned"
    )
    now = _poll(
        lambda: eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"],
        lambda c: c["status"] in ("ACTIVE", "UPDATE_FAILED", "DEGRADED"),
        _budget(ctx, 300.0, 300.0),
        f"capability {name} settling after the update",
        5.0,
    )
    assert (now["status"], now["roleArn"] == second_role) == ("ACTIVE", True), (
        f"after the update the capability is {now['status']!r}, holding the new role: {now['roleArn'] == second_role}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
