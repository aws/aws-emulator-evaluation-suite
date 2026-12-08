"""list-addons-single-item-page-token-refused-as-too-long."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-addons-single-item-page-token-refused-as-too-long"
GROUP = "addons"
SERVICES = ["eks"]

_ADDONS = ("coredns", "kube-proxy", "metrics-server")
_POLICY = "arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
_TAGS = {"sim2real": "list-addons-paging"}


def _budget(ctx, fallback_s: float) -> float:
    left = ctx.time_left()
    return fallback_s if left is None else left


def _gone(fn) -> bool:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _poll_gone(ctx, fn, what: str, cap_s: float) -> None:
    """Poll ``fn`` until it answers ResourceNotFoundException, backing off from 2 s."""
    end = time.monotonic() + min(cap_s, _budget(ctx, cap_s))
    delay = 2.0
    while not _gone(fn):
        if time.monotonic() > end:
            raise AssertionError(f"{what} still exists after its delete")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _make_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-ekspg-role-")
    doc = {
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
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(doc),
        Tags=[{"Key": "sim2real", "Value": _TAGS["sim2real"]}],
    )["Role"]["Arn"]

    def teardown() -> None:
        for call in (
            lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_POLICY),
            lambda: iam.delete_role(RoleName=role),
        ):
            try:
                call()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchEntity":
                    raise

    ctx.on_cleanup(teardown)
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(role), arn), (
        f"CreateRole returned {arn!r}, not a role ARN for the requested name"
    )
    iam.attach_role_policy(RoleName=role, PolicyArn=_POLICY)
    return arn


def _start_cluster(eks, name: str, role_arn: str, subnet_ids: list[str]) -> str:
    """Start the cluster; a just-created role can take a few seconds to become assumable."""
    delay = 2.0
    for attempt in range(8):
        try:
            return eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnet_ids},
                bootstrapSelfManagedAddons=False,
                tags=_TAGS,
            )["cluster"]["arn"]
        except ClientError as exc:
            msg = exc.response["Error"]["Message"].lower()
            if exc.response["Error"]["Code"] != "InvalidParameterException" or "assume" not in msg:
                raise
            if attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


def _until_active(ctx, eks, name: str) -> None:
    end = time.monotonic() + max(60.0, _budget(ctx, 1500.0) - 600.0)
    delay = 2.0
    state = None
    while time.monotonic() < end:
        state = eks.describe_cluster(name=name)["cluster"]["status"]
        if state in ("ACTIVE", "FAILED"):
            break
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    assert state == "ACTIVE", f"cluster status settled at {state!r}, expected 'ACTIVE'"


def _drop_cluster(ctx, eks, name: str) -> None:
    if _gone(lambda: eks.delete_cluster(name=name)):
        return
    _poll_gone(ctx, lambda: eks.describe_cluster(name=name), f"cluster {name}", 900.0)


def _drop_addon(ctx, eks, cluster: str, addon: str) -> None:
    if _gone(lambda: eks.delete_addon(clusterName=cluster, addonName=addon)):
        return
    _poll_gone(
        ctx,
        lambda: eks.describe_addon(clusterName=cluster, addonName=addon),
        f"addon {addon}",
        300.0,
    )


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """ListAddons with maxResults=1 returns one add-on and a nextToken, and refuses that same
    token on the next page as longer than 512 characters; an unpaged ListAddons lists all three.
    """
    eks = ctx.client("eks")
    iam = ctx.client("iam")
    subnet_ids = ctx.network().subnet_ids[:2]
    assert len(subnet_ids) == 2, f"two subnets are needed, the network has {subnet_ids!r}"

    role_arn = _make_role(ctx, iam)
    cluster = ctx.unique_name("sim2real-ekspg-")
    cluster_arn = _start_cluster(eks, cluster, role_arn, subnet_ids)
    ctx.on_cleanup(lambda: _drop_cluster(ctx, eks, cluster))
    assert re.fullmatch(
        r"arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:cluster/" + re.escape(cluster), cluster_arn
    ), f"CreateCluster returned an ARN of unexpected shape: {cluster_arn!r}"
    _until_active(ctx, eks, cluster)

    for addon in _ADDONS:
        made = eks.create_addon(clusterName=cluster, addonName=addon, tags=_TAGS)["addon"]
        ctx.on_cleanup(lambda a=addon: _drop_addon(ctx, eks, cluster, a))
        assert made["addonName"] == addon, f"CreateAddon for {addon!r} answered {made!r}"

    end = time.monotonic() + min(120.0, _budget(ctx, 120.0))
    full = eks.list_addons(clusterName=cluster, maxResults=100)
    while sorted(full["addons"]) != sorted(_ADDONS) and time.monotonic() < end:
        time.sleep(2)
        full = eks.list_addons(clusterName=cluster, maxResults=100)
    assert sorted(full["addons"]) == sorted(_ADDONS), (
        f"an unpaged ListAddons returned {full['addons']!r}, expected {sorted(_ADDONS)!r}"
    )
    assert "nextToken" not in full or full["nextToken"] is None, (
        f"a list that fits one page still carried a nextToken: {full.get('nextToken')!r}"
    )

    first = eks.list_addons(clusterName=cluster, maxResults=1)
    assert len(first["addons"]) == 1, f"maxResults=1 returned {first['addons']!r}"
    assert first["addons"][0] in _ADDONS, f"the first page holds {first['addons']!r}"
    token = first.get("nextToken")
    assert token, f"a one-item page of a three-item list carried no nextToken: {first!r}"

    try:
        follow = eks.list_addons(clusterName=cluster, maxResults=1, nextToken=token)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"ListAddons accepted the issued nextToken: {follow['addons']!r}")
    assert got == (
        "InvalidParameterException",
        "The nextToken parameter should not be greater than 512 characters.",
    ), f"sending the issued nextToken back was answered with {got!r}"

    again = eks.list_addons(clusterName=cluster, maxResults=100)["addons"]
    assert sorted(again) == sorted(_ADDONS), f"after paging, the unpaged list is {again!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
