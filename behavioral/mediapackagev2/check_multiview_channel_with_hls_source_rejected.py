"""multiview-channel-with-hls-source-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "multiview-channel-with-hls-source-rejected"
GROUP = "validation"
SERVICES = ["mediapackagev2"]

NO_CHANNEL = (
    "MediaPackage can't process your request because we can't find your channel. "
    "Verify your channel name or add a channel and then try again"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateChannel refuses a MULTIVIEW channel whose AvailableSources names an HLS channel,
    creating nothing, while the same request naming a CMAF channel succeeds and attaches."""
    mp = ctx.client("mediapackagev2")
    group = ctx.unique_name("sim2real-mpv2-kind-grp-")
    hls = ctx.unique_name("sim2real-mpv2-kind-hls-")
    cmaf = ctx.unique_name("sim2real-mpv2-kind-cmaf-")
    multi = ctx.unique_name("sim2real-mpv2-kind-mv-")

    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: mp.delete_channel_group(ChannelGroupName=group)))
    for name, kind in ((hls, "HLS"), (cmaf, "CMAF")):
        mp.create_channel(
            ChannelGroupName=group, ChannelName=name, InputType=kind, Tags={"sim2real": CHECK}
        )
        ctx.on_cleanup(
            _missing_ok(lambda n=name: mp.delete_channel(ChannelGroupName=group, ChannelName=n))
        )
    # Registered before the create so a wrongly accepted multiview channel is deleted first.
    ctx.on_cleanup(
        _missing_ok(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=multi))
    )

    def create_multiview(source: str):
        return mp.create_channel(
            ChannelGroupName=group,
            ChannelName=multi,
            InputType="MULTIVIEW",
            MultiviewConfiguration={"AvailableSources": [source], "AvailableLayouts": ["LAYOUT_2EH"]},
            Tags={"sim2real": CHECK},
        )

    refused = _refusal(lambda: create_multiview(hls))
    not_cmaf = (
        "Validation error encountered at request.multiviewConfiguration.availableSources: "
        f"The source channel '{hls}' must use CMAF as its input type. "
        "Every channel in AvailableSources must be a CMAF channel."
    )
    assert refused == ("ValidationException", not_cmaf), (
        f"a multiview channel naming an HLS source answered {refused!r}"
    )
    absent = _refusal(lambda: mp.get_channel(ChannelGroupName=group, ChannelName=multi))
    assert absent == ("ResourceNotFoundException", NO_CHANNEL), (
        f"after the refused create, GetChannel on the multiview name answered {absent!r}"
    )
    hls_links = mp.get_channel(ChannelGroupName=group, ChannelName=hls).get(
        "AttachedMultiviewChannels", []
    )
    assert not hls_links, f"the HLS channel lists attached multiview channels {hls_links!r}"

    made = create_multiview(cmaf)
    assert made["InputType"] == "MULTIVIEW", f"the control create returned {made['InputType']!r}"
    deadline = time.monotonic() + 60
    while True:
        links = mp.get_channel(ChannelGroupName=group, ChannelName=cmaf).get(
            "AttachedMultiviewChannels", []
        )
        if links:
            break
        if time.monotonic() > deadline:
            raise AssertionError("the CMAF source listed no attached multiview channel in 60 s")
        time.sleep(2)
    assert links == [multi], f"the CMAF source lists {links!r}, expected only {multi!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
