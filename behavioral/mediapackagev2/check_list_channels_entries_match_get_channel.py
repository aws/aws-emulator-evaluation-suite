"""list-channels-entries-match-get-channel."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-entries-match-get-channel"
GROUP = "representation"
SERVICES = ["mediapackagev2"]

_SHARED = (
    "Arn",
    "AttachedMultiviewChannels",
    "ChannelGroupName",
    "ChannelName",
    "CreatedAt",
    "Description",
    "InputType",
    "ModifiedAt",
    "MultiviewConfiguration",
    "OutputLockingMode",
)


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _listed(mp, group: str) -> dict:
    """Every ListChannels entry of ``group`` keyed by channel name, across pages."""
    out = {}
    for page in mp.get_paginator("list_channels").paginate(
        ChannelGroupName=group, PaginationConfig={"PageSize": 1}
    ):
        for item in page.get("Items", []):
            out[item["ChannelName"]] = item
    return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each ListChannels entry equals GetChannel of the same channel on every member both carry,
    with the Arn and CreatedAt CreateChannel returned, so two channels of different input types
    are never mixed up in the listing.
    """
    mp = ctx.client("mediapackagev2")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(5.0, min(60.0, left / 4))

    group = ctx.unique_name("sim2real-chlist-")
    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: mp.delete_channel_group(ChannelGroupName=g),
                  "ResourceNotFoundException")
    )

    wanted = {
        ctx.unique_name("sim2real-hlsin-"): ("HLS", "Studio feed over HLS ingest"),
        ctx.unique_name("sim2real-cmafin-"): ("CMAF", "Stadium feed over CMAF ingest"),
    }
    created_views = {}
    for channel, (input_type, description) in wanted.items():
        created = mp.create_channel(
            ChannelGroupName=group,
            ChannelName=channel,
            InputType=input_type,
            Description=description,
            Tags={"sim2real": CHECK},
        )
        ctx.on_cleanup(
            _teardown(lambda c=channel: mp.delete_channel(ChannelGroupName=group, ChannelName=c),
                      "ResourceNotFoundException")
        )
        assert re.fullmatch(
            rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:"
            rf"channelGroup/{re.escape(group)}/channel/{re.escape(channel)}",
            created["Arn"],
        ), f"CreateChannel returned an Arn of an unexpected form: {created['Arn']!r}"
        created_views[channel] = created

    deadline = time.monotonic() + budget
    while True:
        gets = {c: mp.get_channel(ChannelGroupName=group, ChannelName=c) for c in wanted}
        listed = _listed(mp, group)
        get_views = {c: {k: g.get(k) for k in _SHARED} for c, g in gets.items()}
        list_views = {c: {k: i.get(k) for k in _SHARED} for c, i in listed.items()}
        if list_views == get_views:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListChannels entries {list_views!r} never matched GetChannel {get_views!r}"
            )
        time.sleep(1.0)

    for channel, (input_type, description) in wanted.items():
        view = get_views[channel]
        assert view["InputType"] == input_type, (
            f"channel created with InputType {input_type!r} reads back {view['InputType']!r}"
        )
        assert view["Description"] == description, (
            f"channel Description reads back {view['Description']!r}, expected {description!r}"
        )
        assert view["ChannelGroupName"] == group and view["ChannelName"] == channel, (
            f"channel names read back as {view['ChannelGroupName']!r}/{view['ChannelName']!r}"
        )
        created = created_views[channel]
        assert view["Arn"] == created["Arn"], "GetChannel Arn differs from the CreateChannel Arn"
        assert list_views[channel]["Arn"] == created["Arn"], (
            "ListChannels Arn differs from the CreateChannel Arn"
        )
        assert isinstance(view["CreatedAt"], datetime.datetime), (
            f"GetChannel CreatedAt {view['CreatedAt']!r} is not a timestamp"
        )
        assert view["CreatedAt"] == created["CreatedAt"], (
            f"GetChannel CreatedAt {view['CreatedAt']!r} differs from the CreateChannel "
            f"CreatedAt {created['CreatedAt']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
