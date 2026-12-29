"""delete-addon-leaves-its-service-account-role-in-iam."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-addon-leaves-its-service-account-role-in-iam"
GROUP = "capabilities"
SERVICES = ["eks", "iam"]

_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_ADDON = "vpc-cni"
_ROLE_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeNetworkInterfaces", "Resource": "*"}],
})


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


def _addon_absent(eks, cluster: str) -> bool:
    try:
        eks.describe_addon(clusterName=cluster, addonName=_ADDON)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _refusal(call) -> tuple:
    """(Code, Message) of the refusal ``call`` raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """DeleteAddon without preserve removes the add-on from EKS but not the IAM role its service account
    was given: IAM still holds the role, with its trust and inline policy unchanged.

    Reference: https://docs.aws.amazon.com/eks/latest/APIReference/API_DeleteAddon.html
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    _, cluster_role = _role(ctx, iam, "eks.amazonaws.com", ["sts:AssumeRole"], _CLUSTER_POLICY)
    sa_name, sa_role = _role(ctx, iam, "pods.eks.amazonaws.com", ["sts:AssumeRole", "sts:TagSession"])
    policy_name = "sim2real-network-reads"
    iam.put_role_policy(RoleName=sa_name, PolicyName=policy_name, PolicyDocument=_ROLE_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=sa_name, PolicyName=policy_name), "NoSuchEntity"))
    trust_before = iam.get_role(RoleName=sa_name)["Role"]["AssumeRolePolicyDocument"]
    cluster = _cluster(ctx, eks, cluster_role)

    eks.create_addon(
        clusterName=cluster,
        addonName=_ADDON,
        serviceAccountRoleArn=sa_role,
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(
        lambda: eks.delete_addon(clusterName=cluster, addonName=_ADDON), "ResourceNotFoundException"))
    addon = _wait(
        lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"],
        lambda a: a["status"] in ("ACTIVE", "CREATE_FAILED", "DEGRADED"),
        _window(ctx, 600.0, 500.0),
        f"add-on {_ADDON} settling",
    )
    assert addon["status"] == "ACTIVE", f"add-on {_ADDON} settled as {addon['status']!r}: {addon.get('health')!r}"
    assert addon["serviceAccountRoleArn"] == sa_role, "the add-on does not name the role it was given"

    eks.delete_addon(clusterName=cluster, addonName=_ADDON, preserve=False)
    _wait(lambda: _addon_absent(eks, cluster), bool, _window(ctx, 600.0, 450.0),
          f"deletion of add-on {_ADDON}")
    gone = _refusal(lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON))
    assert gone == ("ResourceNotFoundException", "The requested resource does not exist."), (
        f"DescribeAddon after the delete answered {gone!r}"
    )
    listed = [n for page in eks.get_paginator("list_addons").paginate(clusterName=cluster)
              for n in page["addons"]]
    assert _ADDON not in listed, f"ListAddons still names the deleted add-on: {listed!r}"

    role = iam.get_role(RoleName=sa_name)["Role"]
    assert role["Arn"] == sa_role, "IAM answers a different ARN for the service account role"
    assert role["AssumeRolePolicyDocument"] == trust_before, (
        f"the role's trust policy changed with the add-on delete: {role['AssumeRolePolicyDocument']!r}"
    )
    kept = iam.get_role_policy(RoleName=sa_name, PolicyName=policy_name)["PolicyDocument"]
    assert kept == json.loads(_ROLE_POLICY), f"the role's inline policy changed: {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
