"""delete-attached-multiview-source-channel-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-attached-multiview-source-channel-rejected"
GROUP = "state"
SERVICES = ["mediapackagev2"]

NO_CHANNEL = (
    "MediaPackage can't process your request because we can't find your channel. "
    "Verify your channel name or add a channel and then try again"
)
STILL_ATTACHED = (
    "This channel can't be deleted because it is referenced as a source by a Multiview channel "
    "in the same channel group. Remove it from the Multiview channel's AvailableSources."
)


def _refusal(call):
    """The (code, message) a refused ``call`` answers; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _missing_ok(undo):
    """A cleanup that treats only ResourceNotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _attached(mp, group: str, channel: str) -> list:
    return sorted(
        mp.get_channel(ChannelGroupName=group, ChannelName=channel).get(
            "AttachedMultiviewChannels", []
        )
    )


def _await_attached(mp, group: str, channel: str, want: list) -> None:
    deadline = time.monotonic() + 60
    while True:
        seen = _attached(mp, group, channel)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{channel} AttachedMultiviewChannels stayed {seen!r}, expected {want!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteChannel refuses with ConflictException a source channel that a multiview channel
    still lists in AvailableSources; once UpdateChannel drops it from the list, the same delete
    succeeds while the remaining source stays attached."""
    mp = ctx.client("mediapackagev2")
    group = ctx.unique_name("sim2real-mpv2-held-grp-")
    left = ctx.unique_name("sim2real-mpv2-held-left-")
    right = ctx.unique_name("sim2real-mpv2-held-right-")
    multi = ctx.unique_name("sim2real-mpv2-held-mv-")

    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: mp.delete_channel_group(ChannelGroupName=group)))
    for name in (left, right):
        mp.create_channel(
            ChannelGroupName=group, ChannelName=name, InputType="CMAF", Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(
            _missing_ok(lambda n=name: mp.delete_channel(ChannelGroupName=group, ChannelName=n))
        )

    layouts = ["LAYOUT_2EH"]
    mp.create_channel(
        ChannelGroupName=group,
        ChannelName=multi,
        InputType="MULTIVIEW",
        MultiviewConfiguration={"AvailableSources": [left, right], "AvailableLayouts": layouts},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _missing_ok(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=multi))
    )
    _await_attached(mp, group, left, [multi])
    _await_attached(mp, group, right, [multi])

    refused = _refusal(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=left))
    assert refused == ("ConflictException", STILL_ATTACHED), (
        f"deleting a source a multiview channel still lists answered {refused!r}"
    )
    survivor = mp.get_channel(ChannelGroupName=group, ChannelName=left)
    assert survivor["ChannelName"] == left, f"GetChannel returned {survivor['ChannelName']!r}"
    sources = mp.get_channel(ChannelGroupName=group, ChannelName=multi)[
        "MultiviewConfiguration"
    ]["AvailableSources"]
    assert sorted(sources) == sorted([left, right]), (
        f"the refused delete changed the multiview sources to {sources!r}"
    )

    mp.update_channel(
        ChannelGroupName=group,
        ChannelName=multi,
        MultiviewConfiguration={"AvailableSources": [right], "AvailableLayouts": layouts},
    )
    _await_attached(mp, group, left, [])

    mp.delete_channel(ChannelGroupName=group, ChannelName=left)
    gone_by = time.monotonic() + 60
    while True:
        try:
            mp.get_channel(ChannelGroupName=group, ChannelName=left)
        except ClientError as err:
            gone = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
            break
        if time.monotonic() > gone_by:
            raise AssertionError("GetChannel still found the deleted source after 60 s")
        time.sleep(2)
    assert gone == ("ResourceNotFoundException", NO_CHANNEL), (
        f"GetChannel on the detached, deleted source answered {gone!r}"
    )
    late_write = _refusal(
        lambda: mp.update_channel(
            ChannelGroupName=group, ChannelName=left, Description="sent to a deleted source"
        )
    )
    assert late_write == ("ResourceNotFoundException", NO_CHANNEL), (
        f"UpdateChannel on the detached, deleted source answered {late_write!r}"
    )
    assert _attached(mp, group, right) == [multi], (
        "the source still listed by the multiview channel lost its attachment"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
