"""channel-group-create-get-and-list-views-agree."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-group-create-get-and-list-views-agree"
GROUP = "representation"
SERVICES = ["mediapackagev2"]

_SHARED = ("Arn", "ChannelGroupName", "CreatedAt", "Description", "ModifiedAt")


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


def _listed_group(mp, name: str):
    """The ListChannelGroups entry for ``name`` across every page, or None."""
    for page in mp.get_paginator("list_channel_groups").paginate(PaginationConfig={"PageSize": 20}):
        for item in page.get("Items", []):
            if item.get("ChannelGroupName") == name:
                return item
    return None


def _views_converge(mp, name: str, want_description: str, budget_s: float):
    """Poll until GetChannelGroup and the listed entry agree and carry ``want_description``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = mp.get_channel_group(ChannelGroupName=name)
        item = _listed_group(mp, name)
        got_view = {k: got.get(k) for k in _SHARED}
        item_view = None if item is None else {k: item.get(k) for k in _SHARED}
        if item_view == got_view and got_view["Description"] == want_description:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListChannelGroups entry {item_view!r} never agreed with GetChannelGroup "
                f"{got_view!r} on {_SHARED!r} with Description {want_description!r}"
            )
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetChannelGroup returns every member CreateChannelGroup set, and the ListChannelGroups entry
    matches GetChannelGroup on each member both carry, before and after a description update
    that issues a new ETag and the ModifiedAt the update returned, leaving Arn, CreatedAt and Tags.
    """
    mp = ctx.client("mediapackagev2")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(5.0, min(60.0, left / 4))

    name = ctx.unique_name("sim2real-cgviews-")
    description = "Regional live events, primary ingest"
    tag_map = {"sim2real": CHECK, "workload": "live-events"}

    created = mp.create_channel_group(
        ChannelGroupName=name, Description=description, Tags=tag_map
    )
    ctx.on_cleanup(
        _teardown(lambda n=name: mp.delete_channel_group(ChannelGroupName=n),
                  "ResourceNotFoundException")
    )
    arn = created["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:channelGroup/{re.escape(name)}",
        arn,
    ), f"CreateChannelGroup returned an Arn of an unexpected form: {arn!r}"

    got = mp.get_channel_group(ChannelGroupName=name)
    assert got["ChannelGroupName"] == name, (
        f"GetChannelGroup ChannelGroupName {got['ChannelGroupName']!r}, expected {name!r}"
    )
    assert got.get("Description") == description, (
        f"GetChannelGroup Description {got.get('Description')!r}, expected {description!r}"
    )
    assert got.get("Tags") == tag_map, (
        f"GetChannelGroup Tags {got.get('Tags')!r}, expected exactly {tag_map!r}"
    )
    assert got["Arn"] == arn, "GetChannelGroup Arn differs from the Arn CreateChannelGroup returned"
    assert got["CreatedAt"] == created["CreatedAt"], (
        f"GetChannelGroup CreatedAt {got['CreatedAt']!r} differs from the create's "
        f"{created['CreatedAt']!r}"
    )
    assert isinstance(got.get("EgressDomain"), str) and got["EgressDomain"], (
        f"GetChannelGroup EgressDomain should be a non-empty string, got {got.get('EgressDomain')!r}"
    )

    first = _views_converge(mp, name, description, budget)

    updated_description = "Regional live events, failover ingest"
    updated = mp.update_channel_group(
        ChannelGroupName=name, ETag=first["ETag"], Description=updated_description
    )
    second = _views_converge(mp, name, updated_description, budget)
    assert second["Arn"] == arn and second["ChannelGroupName"] == name, (
        "after the update GetChannelGroup and its listed entry no longer name the created group"
    )
    assert second["CreatedAt"] == created["CreatedAt"], (
        f"CreatedAt moved on update: {created['CreatedAt']!r} -> {second['CreatedAt']!r}"
    )
    assert second["ModifiedAt"] == updated["ModifiedAt"], (
        f"GetChannelGroup ModifiedAt {second['ModifiedAt']!r} differs from the update's "
        f"{updated['ModifiedAt']!r}"
    )
    assert second["ETag"] != first["ETag"] and second["ETag"] == updated["ETag"], (
        "GetChannelGroup ETag after the update should be the update's new ETag, not the old one"
    )
    assert second.get("Tags") == tag_map, (
        f"a description update changed Tags to {second.get('Tags')!r}, expected {tag_map!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
