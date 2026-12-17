"""create-channel-members-round-trip-through-get-channel."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-members-round-trip-through-get-channel"
GROUP = "representation"
SERVICES = ["mediapackagev2"]


def _missing_ok(undo):
    """A cleanup that treats only ResourceNotFoundException as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _same(label: str, got, want) -> None:
    assert got == want, f"{label}: GetChannel returned {got!r}, CreateChannel was given {want!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetChannel returns every member CreateChannel set on a CMAF channel and on a MULTIVIEW
    channel naming it as a source, and the source then lists that multiview channel in its
    read-only AttachedMultiviewChannels."""
    mp = ctx.client("mediapackagev2")
    group = ctx.unique_name("sim2real-mpv2-echo-grp-")
    source = ctx.unique_name("sim2real-mpv2-echo-cam-")
    multi = ctx.unique_name("sim2real-mpv2-echo-mv-")

    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: mp.delete_channel_group(ChannelGroupName=group)))

    source_spec = {
        "InputType": "CMAF",
        "Description": "primary camera feed",
        "InputSwitchConfiguration": {"MQCSInputSwitching": True, "PreferredInput": 2},
        "OutputHeaderConfiguration": {"PublishMQCS": True},
        "OutputLockingMode": "EPOCH_LOCKED",
        "Tags": {"sim2real": CHECK, "feed": "camera-one"},
    }
    mp.create_channel(ChannelGroupName=group, ChannelName=source, **source_spec)
    ctx.on_cleanup(
        _missing_ok(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=source))
    )

    layouts = ["LAYOUT_2PL", "LAYOUT_4E"]
    multi_spec = {
        "InputType": "MULTIVIEW",
        "Description": "tiled view of the camera feed",
        "MultiviewConfiguration": {"AvailableSources": [source], "AvailableLayouts": layouts},
        "Tags": {"sim2real": CHECK, "feed": "tiled"},
    }
    mp.create_channel(ChannelGroupName=group, ChannelName=multi, **multi_spec)
    ctx.on_cleanup(
        _missing_ok(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=multi))
    )

    cam = mp.get_channel(ChannelGroupName=group, ChannelName=source)
    _same("ChannelGroupName", cam["ChannelGroupName"], group)
    _same("ChannelName", cam["ChannelName"], source)
    for member in ("InputType", "Description", "InputSwitchConfiguration",
                   "OutputHeaderConfiguration", "OutputLockingMode", "Tags"):
        _same(f"source {member}", cam.get(member), source_spec[member])
    assert "MultiviewConfiguration" not in cam, (
        f"a CMAF channel returned a MultiviewConfiguration: {cam['MultiviewConfiguration']!r}"
    )

    tiled = mp.get_channel(ChannelGroupName=group, ChannelName=multi)
    _same("multiview ChannelName", tiled["ChannelName"], multi)
    for member in ("InputType", "Description", "Tags"):
        _same(f"multiview {member}", tiled.get(member), multi_spec[member])
    shown = tiled["MultiviewConfiguration"]
    _same("AvailableSources", shown["AvailableSources"], [source])
    _same("AvailableLayouts", sorted(shown["AvailableLayouts"]), sorted(layouts))

    deadline = time.monotonic() + 60
    while True:
        attached = mp.get_channel(ChannelGroupName=group, ChannelName=source).get(
            "AttachedMultiviewChannels", []
        )
        if attached:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the source channel listed no attached multiview channel in 60 s")
        time.sleep(2)
    assert attached == [multi], (
        f"source AttachedMultiviewChannels was {attached!r}, expected only the multiview channel"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
