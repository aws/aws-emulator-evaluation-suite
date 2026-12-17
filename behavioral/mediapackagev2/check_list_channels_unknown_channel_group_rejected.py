"""list-channels-unknown-channel-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-unknown-channel-group-rejected"
GROUP = "validation"
SERVICES = ["mediapackagev2"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _channel_names(mp, group: str) -> set:
    names = set()
    for page in mp.get_paginator("list_channels").paginate(ChannelGroupName=group):
        names.update(i["ChannelName"] for i in page.get("Items", []))
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListChannels under a channel group that does not exist is refused with
    ResourceNotFoundException, while the same call under an existing group lists its channel.
    """
    mp = ctx.client("mediapackagev2")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(5.0, min(60.0, left / 4))

    group = ctx.unique_name("sim2real-chknown-")
    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda g=group: mp.delete_channel_group(ChannelGroupName=g),
                  "ResourceNotFoundException")
    )
    channel = ctx.unique_name("sim2real-chmember-")
    mp.create_channel(ChannelGroupName=group, ChannelName=channel, Tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda c=channel: mp.delete_channel(ChannelGroupName=group, ChannelName=c),
                  "ResourceNotFoundException")
    )

    deadline = time.monotonic() + budget
    while True:
        names = _channel_names(mp, group)
        if channel in names:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"ListChannels of the existing group never listed its channel: {names!r}")
        time.sleep(1.0)

    absent_group = ctx.unique_name("sim2real-chnever-")
    got = _refusal(lambda: mp.list_channels(ChannelGroupName=absent_group))
    expected = ("ResourceNotFoundException", "MediaPackage can't process your request because we can't find your channel group. Verify your channel group name or add a channel group and then try again")
    assert got == expected, f"ListChannels under a group never created gave {got!r}, expected {expected!r}"

    missing = _refusal(lambda: mp.get_channel_group(ChannelGroupName=absent_group))
    assert missing[0] == "ResourceNotFoundException", (
        f"GetChannelGroup of the never-created group gave {missing!r}; the group must not exist"
    )

    assert channel in _channel_names(mp, group), (
        "after the refused call, ListChannels of the existing group no longer lists its channel"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
