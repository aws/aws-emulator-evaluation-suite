"""update-capability-reconfigures-and-swaps-role-without-a-version-change."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-capability-reconfigures-and-swaps-role-without-a-version-change"
GROUP = "capabilities"
SERVICES = ["eks", "iam"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_TURNED_OFF = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _window(ctx, want: float, reserve: float) -> float:
    """``want`` seconds, shortened so the wait ends before the check's own budget does."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - reserve))


def _wait(read, settled, budget_s: float, what: str):
    """Read until ``settled`` holds, backing off from 2 s up to 30 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not settled after {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _role(ctx, iam, service: str, actions: list, managed: str | None = None) -> tuple[str, str]:
    """A tagged role the given service principal may assume; returns (name, ARN)."""
    name = ctx.unique_name("sim2real-xsvc-eksrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service}, "Action": actions}],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole answered an ARN of unexpected form: {arn!r}"
    )
    if managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=managed)
        ctx.on_cleanup(_teardown(
            lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=managed), "NoSuchEntity"))
    return name, arn


def _drop_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster once nothing on it is still changing, then wait until it is gone."""
    deadline = time.monotonic() + _window(ctx, 1200.0, 10.0)
    for attempt in range(10):
        try:
            eks.delete_cluster(name=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceInUseException" or attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(min(2 ** (attempt + 1), 30))

    def gone() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait(gone, bool, max(5.0, deadline - time.monotonic()), f"deletion of cluster {name}")


def _cluster(ctx, eks, role_arn: str) -> str:
    """An ACTIVE cluster with API-only access and no self-managed add-ons, deleted at the end."""
    subnets = list(ctx.network().subnets.items())
    name = ctx.unique_name("sim2real-xsvc-eks-")
    picked = [sid for _, sid in subnets[:2]]
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": picked},
                accessConfig={"authenticationMode": "API"},
                bootstrapSelfManagedAddons=False,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UnsupportedAvailabilityZoneException":
                valid = set(exc.response.get("validZones") or [])
                picked = [sid for zone, sid in subnets if zone in valid][:2]
                assert len(picked) == 2, f"the network has no two subnets in zones {sorted(valid)!r}"
            elif code != "InvalidParameterException" or attempt == 9:
                raise
            # A role created moments ago is refused until EKS can assume it.
            time.sleep(min(2 ** (attempt + 1), 20))
    ctx.on_cleanup(lambda: _drop_cluster(ctx, eks, name))
    cluster = _wait(
        lambda: eks.describe_cluster(name=name)["cluster"],
        lambda c: c["status"] in ("ACTIVE", "FAILED"),
        _window(ctx, 1200.0, 600.0),
        f"cluster {name} reaching ACTIVE",
    )
    assert cluster["status"] == "ACTIVE", f"cluster {name} settled as {cluster['status']!r}"
    return name


def _drop_capability(ctx, eks, cluster: str, name: str) -> None:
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

    _wait(gone, bool, _window(ctx, 900.0, 300.0), f"deletion of capability {name}")


def _access_principals(eks, cluster: str) -> set:
    found: set = set()
    for page in eks.get_paginator("list_access_entries").paginate(clusterName=cluster):
        found.update(page["accessEntries"])
    return found


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """UpdateCapability changing an ACK capability's role and disabledServices ends Successful with both
    applied, the new IAM role granted an access entry, and the capability's version left as it was.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_UpdateCapability.html
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    _, cluster_role = _role(ctx, iam, "eks.amazonaws.com", ["sts:AssumeRole"], _CLUSTER_POLICY)
    _, first_role = _role(
        ctx, iam, "capabilities.eks.amazonaws.com", ["sts:AssumeRole", "sts:TagSession"])
    second_name, second_role = _role(
        ctx, iam, "capabilities.eks.amazonaws.com", ["sts:AssumeRole", "sts:TagSession"])
    cluster = _cluster(ctx, eks, cluster_role)

    name = ctx.unique_name("sim2real-ack-")
    for attempt in range(10):
        try:
            eks.create_capability(
                clusterName=cluster,
                capabilityName=name,
                type="ACK",
                roleArn=first_role,
                deletePropagationPolicy="RETAIN",
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # The capability role was created moments ago; its trust may not have reached EKS.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(2 ** (attempt + 1), 20))
    ctx.on_cleanup(lambda: _drop_capability(ctx, eks, cluster, name))

    def describe():
        return eks.describe_capability(clusterName=cluster, capabilityName=name)["capability"]

    before = _wait(describe, lambda c: c["status"] in ("ACTIVE", "CREATE_FAILED", "DEGRADED"),
                   _window(ctx, 900.0, 600.0), f"capability {name} settling")
    assert before["status"] == "ACTIVE", f"capability {name} settled as {before['status']!r}"
    version = before["version"]
    assert isinstance(version, str) and version, f"an ACTIVE capability reports version {version!r}"
    assert before["configuration"]["ack"].get("disabledServices", []) == [], (
        f"no service was turned off, yet {before['configuration']['ack']!r} is reported"
    )

    update = eks.update_capability(
        clusterName=cluster,
        capabilityName=name,
        roleArn=second_role,
        configuration={"ack": {"disabledServices": list(_TURNED_OFF)}},
    )["update"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", update["id"]), (
        f"UpdateCapability answered an update id that is not a UUID: {update['id']!r}"
    )
    assert (update["type"], update["status"]) == ("CapabilityUpdate", "InProgress"), (
        f"UpdateCapability answered type and status {(update['type'], update['status'])!r}"
    )
    done = _wait(
        lambda: eks.describe_update(name=cluster, updateId=update["id"], capabilityName=name)["update"],
        lambda u: u["status"] in ("Successful", "Failed", "Cancelled"),
        _window(ctx, 900.0, 500.0),
        f"update {update['id']} of capability {name}",
    )
    assert done["status"] == "Successful", f"the update ended {done['status']!r}: {done.get('errors')!r}"

    after = _wait(describe, lambda c: c["status"] in ("ACTIVE", "DEGRADED"),
                  _window(ctx, 300.0, 450.0), f"capability {name} settling after its update")
    assert after["status"] == "ACTIVE", f"after its update the capability is {after['status']!r}"
    assert after["version"] == version, (
        f"a configuration update moved the capability version from {version!r} to {after['version']!r}"
    )
    assert after["configuration"]["ack"]["disabledServices"] == _TURNED_OFF, (
        f"after the update disabledServices reads {after['configuration']['ack']!r}, sent {_TURNED_OFF!r}"
    )
    iam_arn = iam.get_role(RoleName=second_name)["Role"]["Arn"]
    assert after["roleArn"] == iam_arn, "after the update the capability does not name the new IAM role"
    principals = _wait(
        lambda: _access_principals(eks, cluster),
        lambda found: iam_arn in found,
        _window(ctx, 300.0, 400.0),
        "an access entry for the new capability role",
    )
    assert iam_arn in principals, f"{len(principals)} access entries, none for the new capability role"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
