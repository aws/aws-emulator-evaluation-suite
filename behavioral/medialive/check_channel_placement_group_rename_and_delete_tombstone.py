"""channel-placement-group-rename-and-delete-tombstone."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-placement-group-rename-and-delete-tombstone"
GROUP = "lifecycle"
SERVICES = ["medialive", "iam"]

_NODE_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "medialive.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_ID = re.compile(r"^[0-9]+$")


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A placement group created in a node-less cluster lists UNASSIGNED; a rename shows in the
    listing; delete leaves a DELETED tombstone that the listing omits and a repeated delete returns.
    """
    iam = ctx.client("iam")
    ml = ctx.client("medialive")
    cluster_id = _cluster(ctx, iam, ml)

    first = ctx.unique_name("sim2real-behav-mlcpg-")
    made = ml.create_channel_placement_group(
        ClusterId=cluster_id, Name=first, Tags={"sim2real": first}
    )
    group_id = made["Id"]

    def _drop_group() -> None:
        ml.delete_channel_placement_group(ClusterId=cluster_id, ChannelPlacementGroupId=group_id)
        _gone(ctx, lambda: ml.describe_channel_placement_group(
            ClusterId=cluster_id, ChannelPlacementGroupId=group_id), "placement group")

    ctx.on_cleanup(_teardown(_drop_group, "NotFoundException"))
    assert _ID.match(group_id), f"placement group Id {group_id!r} is not numeric"
    cluster_arn = ml.describe_cluster(ClusterId=cluster_id)["Arn"]
    want_arn = (cluster_arn.replace(":cluster:", ":channelPlacementGroup:", 1)
                + f"/{group_id}")
    got = (made["Arn"], made["ClusterId"], made["Name"], made["Nodes"], made["Channels"],
           made["State"])
    want = (want_arn, cluster_id, first, [], [], "UNASSIGNED")
    assert got == want, f"CreateChannelPlacementGroup returned {got!r}, expected {want!r}"

    listed = [(g["Id"], g["Name"], g["State"]) for g in _groups(ml, cluster_id)]
    assert listed == [(group_id, first, "UNASSIGNED")], (
        f"the cluster's only placement group lists as {listed!r}"
    )

    second = f"{first}-renamed"
    renamed = ml.update_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id, Name=second
    )
    got = (renamed["Id"], renamed["Name"], renamed["Nodes"], renamed["State"])
    assert got == (group_id, second, [], "UNASSIGNED"), f"UpdateChannelPlacementGroup gave {got!r}"
    listed = [(g["Id"], g["Name"]) for g in _groups(ml, cluster_id)]
    assert listed == [(group_id, second)], f"after the rename the cluster lists {listed!r}"

    dropped = ml.delete_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id
    )
    got = (dropped["Id"], dropped["Name"])
    assert got == (group_id, second), f"DeleteChannelPlacementGroup answered for {got!r}"
    tomb = _state_until(ctx, lambda: ml.describe_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id), {"DELETED"})
    got = (tomb["State"], tomb["Name"], tomb["Arn"])
    assert got == ("DELETED", second, want_arn), f"the deleted group reads {got!r}"

    listed = [g["Id"] for g in _groups(ml, cluster_id)]
    assert listed == [], f"the cluster still lists placement groups {listed!r} after the delete"

    again = ml.delete_channel_placement_group(
        ClusterId=cluster_id, ChannelPlacementGroupId=group_id
    )
    got = (again["Id"], again["State"])
    assert got == (group_id, "DELETED"), f"a second delete of the group returned {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
