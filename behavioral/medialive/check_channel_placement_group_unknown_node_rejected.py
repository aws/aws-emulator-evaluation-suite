"""channel-placement-group-unknown-node-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-placement-group-unknown-node-rejected"
GROUP = "validation"
SERVICES = ["medialive", "iam"]

_NODE_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ABSENT_NODE = "1234567"
# The refusal names the node's ARN; partition, Region, account and cluster id are masked.
_NODE_NOT_FOUND = re.compile(
    r"Node arn:aws[a-z-]*:medialive:[a-z0-9-]+:[0-9]{12}:node:[0-9]+/" + _ABSENT_NODE
    + r" not found")
_NOT_FOUND_TAIL = f"/{_ABSENT_NODE} not found"


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _state_until(ctx, read, wanted: set, floor_s: float = 30.0):
    """Poll ``read()`` until its State is in ``wanted``; return the last answer either way."""
    deadline = time.monotonic() + max(floor_s, min(240.0, ctx.time_left() - 60.0))
    while True:
        got = read()
        if got.get("State") in wanted or time.monotonic() > deadline:
            return got
        time.sleep(2)


def _gone(ctx, read, what: str) -> None:
    got = _state_until(ctx, read, {"DELETED"})
    if got.get("State") != "DELETED":
        raise AssertionError(f"{what} State {got.get('State')!r} after delete, expected 'DELETED'")


def _groups(ml, cluster_id: str) -> list:
    """Every channel placement group ListChannelPlacementGroups returns for the cluster."""
    out, token = [], None
    while True:
        kw = {"ClusterId": cluster_id, **({"NextToken": token} if token else {})}
        page = ml.list_channel_placement_groups(**kw)
        out.extend(page.get("ChannelPlacementGroups", []))
        token = page.get("NextToken")
        if not token:
            return out


def _cluster(ctx, iam, ml) -> str:
    """An ACTIVE on-premises cluster with no node, on its own network; its Id."""
    role = ctx.unique_name("sim2real-behav-mlnode-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_NODE_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": role}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    net_name = ctx.unique_name("sim2real-behav-mlnet-")
    cidr = f"10.{secrets.randbelow(200) + 20}.{secrets.randbelow(256)}.0/24"
    network_id = ml.create_network(
        Name=net_name, IpPools=[{"Cidr": cidr}], Tags={"sim2real": net_name}
    )["Id"]

    def _drop_network() -> None:
        ml.delete_network(NetworkId=network_id)
        _gone(ctx, lambda: ml.describe_network(NetworkId=network_id), "network")

    ctx.on_cleanup(_teardown(_drop_network, "NotFoundException"))

    name = ctx.unique_name("sim2real-behav-mlcl-")
    settings = {"DefaultRoute": "eth0",
                "InterfaceMappings": [{"LogicalInterfaceName": "eth0", "NetworkId": network_id}]}
    created = None
    for attempt in range(6):
        try:
            created = ml.create_cluster(
                ClusterType="ON_PREMISES", InstanceRoleArn=role_arn, Name=name,
                NetworkSettings=settings, Tags={"sim2real": name},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be visible to MediaLive yet.
            if exc.response["Error"]["Code"] != "BadRequestException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    cluster_id = created["Id"]

    def _drop_cluster() -> None:
        ml.delete_cluster(ClusterId=cluster_id)
        _gone(ctx, lambda: ml.describe_cluster(ClusterId=cluster_id), "cluster")

    ctx.on_cleanup(_teardown(_drop_cluster, "NotFoundException"))
    ready = _state_until(ctx, lambda: ml.describe_cluster(ClusterId=cluster_id), {"ACTIVE"})
    assert ready["State"] == "ACTIVE", f"cluster State {ready['State']!r}, expected 'ACTIVE'"
    return cluster_id


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Naming a node the cluster does not hold is refused with NotFoundException on create and on
    update; neither call creates or changes a group, and the same update without it succeeds.
    """
    iam = ctx.client("iam")
    ml = ctx.client("medialive")
    cluster_id = _cluster(ctx, iam, ml)

    name = ctx.unique_name("sim2real-behav-mlcpg-")
    group_id = ml.create_channel_placement_group(
        ClusterId=cluster_id, Name=name, Tags={"sim2real": name}
    )["Id"]

    def _drop_group() -> None:
        ml.delete_channel_placement_group(ClusterId=cluster_id, ChannelPlacementGroupId=group_id)
        _gone(ctx, lambda: ml.describe_channel_placement_group(
            ClusterId=cluster_id, ChannelPlacementGroupId=group_id), "placement group")

    ctx.on_cleanup(_teardown(_drop_group, "NotFoundException"))

    refused_name = f"{name}-refused"
    got = _error(lambda: ml.update_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id, Name=refused_name,
        Nodes=[_ABSENT_NODE]))
    assert got[0] == "NotFoundException", f"update naming an absent node gave {got!r}"
    message = got[1] or ""
    assert message.startswith("Node arn:") and message.endswith(_NOT_FOUND_TAIL), (
        f"update refusal message {message!r}")
    assert _NODE_NOT_FOUND.fullmatch(message), f"update refusal message {message!r}"
    read = ml.describe_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id)
    got = (read["Name"], read["Nodes"], read["State"])
    assert got == (name, [], "UNASSIGNED"), f"the refused update changed the group: {got!r}"

    got = _error(lambda: ml.create_channel_placement_group(
        ClusterId=cluster_id, Name=refused_name, Nodes=[_ABSENT_NODE]))
    assert got[0] == "NotFoundException", f"create naming an absent node gave {got!r}"
    message = got[1] or ""
    assert message.startswith("Node arn:") and message.endswith(_NOT_FOUND_TAIL), (
        f"create refusal message {message!r}")
    assert _NODE_NOT_FOUND.fullmatch(message), f"create refusal message {message!r}"
    listed = sorted((g["Id"], g["Name"]) for g in _groups(ml, cluster_id))
    assert listed == [(group_id, name)], f"after the refused create the cluster lists {listed!r}"

    # The legal neighbour: the same update with an empty node list.
    accepted = ml.update_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id, Name=refused_name, Nodes=[])
    got = (accepted["Id"], accepted["Name"], accepted["Nodes"])
    assert got == (group_id, refused_name, []), f"the update without the node gave {got!r}"
    read = ml.describe_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id)
    assert read["Name"] == refused_name, f"the accepted rename reads back as {read['Name']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
