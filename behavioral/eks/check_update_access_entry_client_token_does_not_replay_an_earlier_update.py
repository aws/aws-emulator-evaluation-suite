"""update-access-entry-client-token-does-not-replay-an-earlier-update."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-access-entry-client-token-does-not-replay-an-earlier-update"
GROUP = "access-entries"
SERVICES = ["eks"]

_CONTROL_PLANE_POLICY = "AmazonEKSClusterPolicy"
# Zone ids EKS does not place a control plane in; a subnet there is refused at CreateCluster.
_NO_CONTROL_PLANE_ZONES = {"use1-az3", "usw1-az2", "usw2-az4", "cac1-az3", "cac1-az4"}
_GROUP_FIRST = "sim2real-replay-first"
_GROUP_SECOND = "sim2real-replay-second"


def _wait_for(ctx, read, ok, label: str, cap_s: float):
    """Read until ok(value); pauses grow from 2 s; raises once cap_s (or the run budget) is spent."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 20.0))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {label}; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _drop(fn, *gone_codes: str):
    """Teardown running fn(); only the resource's own not-found codes count as already gone."""
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return undo


def _role(ctx, prefix: str, service: str, managed: str | None = None) -> str:
    """A role of the check's own that ``service`` may assume; deleted in teardown."""
    iam = ctx.client("iam")
    name = ctx.unique_name(prefix)
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if managed:
        partition = arn.split(":")[1]
        policy = f"arn:{partition}:iam::aws:policy/{managed}"
        iam.attach_role_policy(RoleName=name, PolicyArn=policy)
        ctx.on_cleanup(_drop(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    return arn


def _control_plane_subnets(ctx) -> list[str]:
    """Two shared-network subnets in distinct zones that can hold an EKS control plane."""
    rows = ctx.client("ec2").describe_subnets(SubnetIds=list(ctx.network().subnet_ids))["Subnets"]
    picked: dict[str, str] = {}
    for row in sorted(rows, key=lambda r: r["AvailabilityZoneId"]):
        if row["AvailabilityZoneId"] not in _NO_CONTROL_PLANE_ZONES:
            picked.setdefault(row["AvailabilityZoneId"], row["SubnetId"])
    assert len(picked) >= 2, f"need two usable zones for a control plane, the network has {sorted(picked)!r}"
    return sorted(picked.values())[:2]


def _remove_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster, then wait until DescribeCluster answers not-found."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise

    def present() -> bool:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return False
            raise
        return True

    _wait_for(ctx, present, lambda p: not p, f"cluster {name} to be deleted", 1200.0)


def _api_mode_cluster(ctx, eks) -> str:
    """An ACTIVE cluster of the check's own that authenticates through access entries only."""
    role_arn = _role(ctx, "sim2real-eksrp-cp-", "eks.amazonaws.com", _CONTROL_PLANE_POLICY)
    subnets = _control_plane_subnets(ctx)
    name = ctx.unique_name("sim2real-eksrp-")
    for attempt in range(8):
        try:
            eks.create_cluster(name=name, roleArn=role_arn, resourcesVpcConfig={"subnetIds": subnets},
                               accessConfig={"authenticationMode": "API"}, tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # EKS may not yet be able to assume a role created moments ago.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2.0 * 2 ** attempt)
    ctx.on_cleanup(lambda: _remove_cluster(ctx, eks, name))
    status = _wait_for(ctx, lambda: eks.describe_cluster(name=name)["cluster"]["status"],
                       lambda s: s in ("ACTIVE", "FAILED"), f"cluster {name} to settle", 1500.0)
    assert status == "ACTIVE", f"cluster {name} settled {status!r}, expected ACTIVE"
    return name


def _entry(eks, cluster: str, principal: str) -> dict:
    return eks.describe_access_entry(clusterName=cluster, principalArn=principal)["accessEntry"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """UpdateAccessEntry applies every call even when it repeats an earlier client token: resent after
    a newer update it restores its groups, and reused with other groups it applies those."""
    eks = ctx.client("eks")
    cluster = _api_mode_cluster(ctx, eks)
    principal = _role(ctx, "sim2real-eksrp-who-", "ec2.amazonaws.com")

    for attempt in range(8):
        try:
            eks.create_access_entry(clusterName=cluster, principalArn=principal, type="STANDARD",
                                    tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-created role may not be visible to EKS yet.
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 7:
                raise
            time.sleep(2.0 * 2 ** attempt)
    ctx.on_cleanup(_drop(lambda: eks.delete_access_entry(clusterName=cluster, principalArn=principal),
                         "ResourceNotFoundException"))

    def update(groups: list[str], token: str) -> list[str]:
        sent = eks.update_access_entry(clusterName=cluster, principalArn=principal,
                                       kubernetesGroups=groups, clientRequestToken=token)["accessEntry"]
        return sent["kubernetesGroups"]

    def stored() -> list[str]:
        return _entry(eks, cluster, principal)["kubernetesGroups"]

    token = str(uuid.uuid4())
    first = update([_GROUP_FIRST], token)
    assert first == [_GROUP_FIRST], f"the first update returned groups {first!r}"
    _wait_for(ctx, stored, lambda g: g == [_GROUP_FIRST], "the first update to reach DescribeAccessEntry", 60.0)

    moved = update([_GROUP_SECOND], str(uuid.uuid4()))
    assert moved == [_GROUP_SECOND], f"an update under a new token returned {moved!r}"
    _wait_for(ctx, stored, lambda g: g == [_GROUP_SECOND], "the newer update to reach DescribeAccessEntry", 60.0)

    resent = update([_GROUP_FIRST], token)
    assert resent == [_GROUP_FIRST], f"the resent first update returned {resent!r}"
    _wait_for(ctx, stored, lambda g: g == [_GROUP_FIRST], f"the resent first update to restore [{_GROUP_FIRST!r}]", 60.0)

    reused = update([_GROUP_SECOND], token)
    assert reused == [_GROUP_SECOND], f"the reused token with other groups returned {reused!r}"
    _wait_for(ctx, stored, lambda g: g == [_GROUP_SECOND],
              f"the reused token with other groups to set [{_GROUP_SECOND!r}]", 60.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
