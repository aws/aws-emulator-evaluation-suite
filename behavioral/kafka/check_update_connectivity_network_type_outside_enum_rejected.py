"""update-connectivity-network-type-outside-enum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-connectivity-network-type-outside-enum-rejected"
GROUP = "connectivity-validation"
SERVICES = ["kafka"]

_ACTIVE_WAIT_S = 1500.0
_GONE_WAIT_S = 1500.0
_ID = r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}(-[a-z0-9]+)?"


def _refusal(fn):
    """The (Error.Code, Error.Message) ``fn`` raises; an unexpected success raises with its result."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _bounded(ctx, default_s: float) -> float:
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 60.0))


def _settled(ctx, msk, arn: str) -> dict:
    """Poll the cluster until it leaves CREATING; fail loudly unless it is ACTIVE."""
    deadline = time.monotonic() + _bounded(ctx, _ACTIVE_WAIT_S)
    delay = 2.0
    while True:
        info = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
        if info["State"] != "CREATING":
            assert info["State"] == "ACTIVE", f"the cluster settled in {info['State']!r}, not ACTIVE"
            return info
        if time.monotonic() > deadline:
            raise AssertionError(f"the cluster was still {info['State']!r} when the wait ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _delete_cluster(ctx, msk, arn: str) -> None:
    """Delete once the cluster is out of a transition, then wait until it is gone."""
    deadline = time.monotonic() + _bounded(ctx, _GONE_WAIT_S)
    requested = False
    delay = 2.0
    while True:
        try:
            state = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if not requested and state in ("ACTIVE", "FAILED"):
            msk.delete_cluster(ClusterArn=arn)
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {state!r} at the end of its teardown window")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _operations(msk, arn: str, name: str) -> list:
    """Every OperationArn the cluster lists, each shape-checked as it is read."""
    shape = re.compile(
        rf"^arn:aws[a-z-]*:kafka:[a-z0-9-]+:\d{{12}}:cluster-operation/{re.escape(name)}/{_ID}/{_ID}$"
    )
    ops, token = [], None
    while True:
        kwargs = {"ClusterArn": arn}
        if token:
            kwargs["NextToken"] = token
        page = msk.list_cluster_operations_v2(**kwargs)
        for op in page.get("ClusterOperationInfoList", []):
            assert shape.match(op["OperationArn"]), "a listed OperationArn is not a cluster-operation ARN"
            ops.append(op["OperationArn"])
        token = page.get("NextToken")
        if not token:
            return ops


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateConnectivity on a live serverless cluster refuses a NetworkType outside IPV4 and DUAL,
    starts no operation and leaves it IPV4 at its version; DUAL passes the value check and is
    refused only for a CurrentVersion the cluster never held.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/serverless-config-dual-stack.html
    """
    msk = ctx.client("kafka")
    net = ctx.network()
    zones = net.availability_zones
    assert len(zones) >= 2, f"the network spans {len(zones)} availability zone(s); two are needed"
    subnets = [net.subnets[az] for az in zones[:2]]

    name = ctx.unique_name("sim2real-behav-kafka-nt-")
    created = msk.create_cluster_v2(
        ClusterName=name,
        Serverless={
            "VpcConfigs": [{"SubnetIds": subnets, "SecurityGroupIds": [net.security_group_id]}],
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
        },
        Tags={"sim2real": CHECK},
    )
    arn = created["ClusterArn"]
    ctx.on_cleanup(lambda a=arn: _delete_cluster(ctx, msk, a))
    assert re.match(
        rf"^arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:cluster/{re.escape(name)}/{_ID}$",
        arn,
    ), "CreateClusterV2 returned a ClusterArn that is not a cluster ARN for this name"
    assert created["ClusterName"] == name, f"create echoed name {created['ClusterName']!r}"

    before = _settled(ctx, msk, arn)
    version = before["CurrentVersion"]
    assert version, f"an ACTIVE cluster reported CurrentVersion {version!r}"
    network = before["Serverless"].get("ConnectivityInfo", {}).get("NetworkType")
    assert network == "IPV4", f"a new serverless cluster reported NetworkType {network!r}, not IPV4"
    ops_before = set(_operations(msk, arn, name))

    code, message = _refusal(
        lambda: msk.update_connectivity(
            ClusterArn=arn, CurrentVersion=version, ConnectivityInfo={"NetworkType": "IPV6"}
        )
    )
    assert code == "BadRequestException", f"NetworkType IPV6 was refused with code {code!r}"
    assert message == "You can change the network type from IPv4 to DUAL only. No other values are supported.", (
        f"NetworkType IPV6 was refused with message {message!r}"
    )

    after = msk.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
    assert after["State"] == "ACTIVE", f"after the refusal the cluster is {after['State']!r}"
    assert after["CurrentVersion"] == version, (
        f"the refused update moved CurrentVersion from {version!r} to {after['CurrentVersion']!r}"
    )
    still = after["Serverless"].get("ConnectivityInfo", {}).get("NetworkType")
    assert still == "IPV4", f"after the refusal NetworkType reads {still!r}, not IPV4"
    started = set(_operations(msk, arn, name)) - ops_before
    assert not started, f"the refused update started {len(started)} cluster operation(s)"

    # DUAL at a version the cluster never held: it passes the value check and is refused for the version.
    stale = version + "0"
    code, message = _refusal(
        lambda: msk.update_connectivity(
            ClusterArn=arn, CurrentVersion=stale, ConnectivityInfo={"NetworkType": "DUAL"}
        )
    )
    assert code == "BadRequestException", f"DUAL with a stale CurrentVersion was refused with code {code!r}"
    assert message == "One or more of the parameters are not valid.", (
        f"DUAL with a stale CurrentVersion was refused with message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
