"""update-addon-unknown-resolve-conflicts-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-addon-unknown-resolve-conflicts-rejected"
GROUP = "addon-validation"
SERVICES = ["eks"]

_ADDON = "kube-proxy"
_CLUSTER_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _teardown(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _wait_for(ctx, read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Read until ``done(value)``; reads first, backs off up to 15 s, bounded by the check's time."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(left - 30, 5)))
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 1.5, 15.0)


def _gone(ctx, read, what: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException."""

    def probe():
        try:
            return read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    _wait_for(ctx, probe, lambda v: v is None, what, budget_s)


def _delete_group(ctx, ec2, group_id: str) -> None:
    """Delete the cluster's security group once the network interfaces EKS made have released it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 60.0)


def _cluster(ctx) -> str:
    """An ACTIVE cluster of the check's own, with its role and security group."""
    eks, iam, ec2 = ctx.client("eks"), ctx.client("iam"), ctx.client("ec2")
    net = ctx.network()
    subnets = list(net.subnet_ids)[:2]
    assert len(subnets) == 2, f"a cluster needs subnets in two zones; the network has {subnets!r}"

    role = ctx.unique_name("sim2real-behav-eksaddon-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "eks.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_CLUSTER_POLICY), "NoSuchEntity"))

    group_id = ec2.create_security_group(
        VpcId=net.vpc_id, GroupName=ctx.unique_name("sim2real-behav-eksaddon-sg-"),
        Description="sim2real cluster security group",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_group(ctx, ec2, group_id))

    name = ctx.unique_name("sim2real-behav-eksaddon-")
    # A new role is not assumable by EKS until IAM propagates it; nothing reports that, so retry.
    for attempt in range(10):
        try:
            eks.create_cluster(
                name=name, roleArn=role_arn, tags={"sim2real": CHECK},
                resourcesVpcConfig={"subnetIds": subnets, "securityGroupIds": [group_id]})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterException" or attempt == 9:
                raise
            time.sleep(min(3 * 2 ** attempt, 20))

    def drop_cluster() -> None:
        try:
            eks.delete_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _gone(ctx, lambda: eks.describe_cluster(name=name), f"deletion of cluster {name}", 1200)

    ctx.on_cleanup(drop_cluster, holds_earlier=True)
    status = _wait_for(ctx, lambda: eks.describe_cluster(name=name)["cluster"]["status"],
                       lambda s: s != "CREATING", f"cluster {name} leaving CREATING", 1500, 10.0)
    assert status == "ACTIVE", f"the cluster settled in {status!r}, not ACTIVE"
    return name


def _addon_updates(eks, name: str) -> list[str]:
    ids, token = [], None
    while True:
        page = eks.list_updates(name=name, addonName=_ADDON, **({"nextToken": token} if token else {}))
        ids += page["updateIds"]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AmazonEKSClusterPolicy")
def run(ctx) -> None:
    """UpdateAddon refuses a resolveConflicts value outside NONE, OVERWRITE and PRESERVE and records
    no update, while PRESERVE on the same add-on starts an AddonUpdate that completes.

    Reference: https://docs.aws.amazon.com/eks/latest/userguide/updating-an-add-on.html
    """
    eks = ctx.client("eks")
    name = _cluster(ctx)

    eks.create_addon(clusterName=name, addonName=_ADDON, resolveConflicts="OVERWRITE",
                     tags={"sim2real": CHECK})

    def drop_addon() -> None:
        try:
            eks.delete_addon(clusterName=name, addonName=_ADDON)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        _gone(ctx, lambda: eks.describe_addon(clusterName=name, addonName=_ADDON),
              f"deletion of add-on {_ADDON}", 600)

    ctx.on_cleanup(drop_addon, holds_earlier=True)
    settled = _wait_for(
        ctx, lambda: eks.describe_addon(clusterName=name, addonName=_ADDON)["addon"],
        lambda a: a["status"] != "CREATING", f"add-on {_ADDON} leaving CREATING", 600)
    assert settled["status"] == "ACTIVE", f"the add-on settled in {settled['status']!r}: {settled!r}"
    version = settled["addonVersion"]
    assert _addon_updates(eks, name) == [], "a newly created add-on already lists updates"

    got = _refusal(lambda: eks.update_addon(
        clusterName=name, addonName=_ADDON, resolveConflicts="MERGE"))
    want = ("InvalidParameterException",
            "Resolve conflicts option MERGE is not supported for operation UpdateAddon")
    assert got == want, f"UpdateAddon with resolveConflicts MERGE answered {got!r}, expected {want!r}"

    after = eks.describe_addon(clusterName=name, addonName=_ADDON)["addon"]
    assert (after["status"], after["addonVersion"]) == ("ACTIVE", version), (
        f"the refused update changed the add-on to {after['status']!r} {after['addonVersion']!r}")
    assert _addon_updates(eks, name) == [], (
        f"the refused update was recorded: {_addon_updates(eks, name)!r}")

    update = eks.update_addon(clusterName=name, addonName=_ADDON, resolveConflicts="PRESERVE")["update"]
    assert update["type"] == "AddonUpdate", f"PRESERVE started a {update['type']!r} update"
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", update["id"]), (
        f"the PRESERVE update id is not a lowercase UUID: {update['id']!r}")
    listed = _wait_for(ctx, lambda: _addon_updates(eks, name), lambda ids: update["id"] in ids,
                       "the PRESERVE update appearing in ListUpdates", 120)
    assert listed == [update["id"]], f"the add-on lists updates {listed!r}, expected only the PRESERVE one"
    final = _wait_for(
        ctx, lambda: eks.describe_update(name=name, updateId=update["id"], addonName=_ADDON)["update"],
        lambda u: u["status"] not in ("InProgress",), "the PRESERVE update finishing", 600)
    assert final["status"] == "Successful", f"the PRESERVE update ended {final['status']!r}: {final!r}"
    params = {p["type"]: p["value"] for p in final["params"]}
    assert params.get("ResolveConflicts") == "PRESERVE", (
        f"the update records params {params!r}, expected ResolveConflicts PRESERVE")
    _wait_for(ctx, lambda: eks.describe_addon(clusterName=name, addonName=_ADDON)["addon"]["status"],
              lambda s: s == "ACTIVE", "the add-on returning to ACTIVE", 300)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
