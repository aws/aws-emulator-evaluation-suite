"""addon-namespace-config-over-63-characters-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "addon-namespace-config-over-63-characters-rejected"
GROUP = "addons"
SERVICES = ["eks"]

_ADDON = "metrics-server"
_TAG = {"sim2real": "addon-namespace-bound"}


def _left(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else left


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _cluster_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-eksns-role-")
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
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]

    def drop_role() -> None:
        try:
            iam.detach_role_policy(
                RoleName=name, PolicyArn="arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(drop_role)
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/sim2real-eksns-role-[0-9a-f]+", arn), (
        f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    )
    iam.attach_role_policy(
        RoleName=name, PolicyArn="arn:aws:iam::aws:policy/AmazonEKSClusterPolicy"
    )
    return arn


def _remove_cluster(ctx, eks, name: str) -> None:
    """Delete the cluster and wait until DescribeCluster no longer finds it."""
    try:
        eks.delete_cluster(name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + min(900.0, _left(ctx, 900.0))
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            eks.describe_cluster(name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    raise AssertionError(f"cluster {name} was still present when the cleanup budget ran out")


def _remove_addon(ctx, eks, cluster: str) -> None:
    try:
        eks.delete_addon(clusterName=cluster, addonName=_ADDON)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + min(600.0, _left(ctx, 600.0))
    pause = 2.0
    while time.monotonic() < deadline:
        try:
            eks.describe_addon(clusterName=cluster, addonName=_ADDON)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    raise AssertionError(f"addon {_ADDON} on {cluster} was still present at the end of cleanup")


def _create_cluster(ctx, eks, name: str, role_arn: str, subnets: list[str]) -> None:
    """CreateCluster, retrying only while the new role is not yet assumable by EKS."""
    pause = 2.0
    for attempt in range(8):
        try:
            eks.create_cluster(
                name=name,
                roleArn=role_arn,
                resourcesVpcConfig={"subnetIds": subnets},
                bootstrapSelfManagedAddons=False,
                tags=_TAG,
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidParameterException" and "assume" in err[
                "Message"
            ].lower()
            if not propagating or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _wait_active(ctx, eks, name: str) -> None:
    deadline = time.monotonic() + max(60.0, _left(ctx, 1500.0) - 600.0)
    pause = 2.0
    status = None
    while time.monotonic() < deadline:
        status = eks.describe_cluster(name=name)["cluster"]["status"]
        if status in ("ACTIVE", "FAILED"):
            break
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    assert status == "ACTIVE", f"cluster {name} ended in status {status!r}, expected 'ACTIVE'"


def _namespace(seed: str, length: int) -> str:
    """An RFC 1123 label of exactly ``length`` characters, unique to this run."""
    core = re.sub(r"[^a-z0-9]", "", seed.lower())
    return (core + "n" * length)[:length]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "depends:aws-managed-policy:AmazonEKSClusterPolicy",
    "plane:control",
)
def run(ctx) -> None:
    """CreateAddon refuses a namespaceConfig namespace of 64 characters and installs nothing,
    while the same add-on with a 63-character namespace is created and reads back that namespace.
    """
    eks = ctx.client("eks")
    raw = ctx.client("eks", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    subnets = ctx.network().subnet_ids[:2]
    assert len(subnets) == 2, f"the network offered {len(subnets)} subnet(s), two are needed"

    role_arn = _cluster_role(ctx, iam)
    cluster = ctx.unique_name("sim2real-eksns-")
    _create_cluster(ctx, eks, cluster, role_arn, subnets)
    ctx.on_cleanup(lambda: _remove_cluster(ctx, eks, cluster))
    _wait_active(ctx, eks, cluster)
    ctx.on_cleanup(lambda: _remove_addon(ctx, eks, cluster))

    too_long = _namespace(cluster, 64)
    got = _refusal(
        lambda: raw.create_addon(
            clusterName=cluster,
            addonName=_ADDON,
            namespaceConfig={"namespace": too_long},
            tags=_TAG,
        )
    )
    absent = _refusal(lambda: eks.describe_addon(clusterName=cluster, addonName=_ADDON))
    assert got == (
        "InvalidParameterException",
        "Provided namespace value is not a valid RFC 1123 DNS label",
    ), f"a 64-character namespace was answered with {got!r}"
    assert absent == ("ResourceNotFoundException", "The requested resource does not exist."), (
        f"after the refusal DescribeAddon answered {absent!r}"
    )
    listed = eks.list_addons(clusterName=cluster)["addons"]
    assert _ADDON not in listed, f"the refused add-on is listed: {listed!r}"

    at_bound = _namespace(cluster, 63)
    created = eks.create_addon(
        clusterName=cluster, addonName=_ADDON, namespaceConfig={"namespace": at_bound}, tags=_TAG
    )["addon"]
    assert created["addonName"] == _ADDON, f"CreateAddon answered for {created['addonName']!r}"
    assert re.fullmatch(
        r"arn:aws[a-z-]*:eks:[a-z0-9-]+:\d{12}:addon/" + re.escape(cluster) + r"/" + _ADDON
        + r"/[0-9a-f-]+",
        created["addonArn"],
    ), f"CreateAddon returned an addon ARN of unexpected shape: {created['addonArn']!r}"
    assert created["namespaceConfig"] == {"namespace": at_bound}, (
        f"CreateAddon echoed namespaceConfig {created.get('namespaceConfig')!r}"
    )

    read = eks.describe_addon(clusterName=cluster, addonName=_ADDON)["addon"]
    assert read["namespaceConfig"] == {"namespace": at_bound}, (
        f"DescribeAddon read namespaceConfig {read.get('namespaceConfig')!r}, "
        f"expected the {len(at_bound)}-character namespace"
    )
    assert read["addonArn"] == created["addonArn"], "DescribeAddon returned a different add-on ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
