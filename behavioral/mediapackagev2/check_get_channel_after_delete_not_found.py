"""get-channel-after-delete-not-found."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-channel-after-delete-not-found"
GROUP = "state"
SERVICES = ["mediapackagev2"]

NO_CHANNEL = (
    "MediaPackage can't process your request because we can't find your channel. "
    "Verify your channel name or add a channel and then try again"
)
NO_POLICY = (
    "MediaPackage can't process your request because we can't find your policy. "
    "Attach a policy to your resource and then try again"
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


def _channel_names(mp, group: str) -> list:
    names, token = [], None
    for _ in range(20):
        kwargs = {"ChannelGroupName": group}
        if token:
            kwargs["NextToken"] = token
        page = mp.list_channels(**kwargs)
        names.extend(item["ChannelName"] for item in page["Items"])
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListChannels kept returning a NextToken after 20 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deleted channel answers GetChannel and UpdateChannel with ResourceNotFoundException,
    leaves ListChannels, and its name can be reused for a new channel that inherits neither
    the old description nor the old channel policy."""
    mp = ctx.client("mediapackagev2")
    group = ctx.unique_name("sim2real-mpv2-gone-grp-")
    channel = ctx.unique_name("sim2real-mpv2-gone-ch-")

    mp.create_channel_group(ChannelGroupName=group, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: mp.delete_channel_group(ChannelGroupName=group)))

    first = mp.create_channel(
        ChannelGroupName=group,
        ChannelName=channel,
        Description="original channel before deletion",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(
        _missing_ok(lambda: mp.delete_channel(ChannelGroupName=group, ChannelName=channel))
    )
    arn_form = (
        rf"arn:[^:]+:mediapackagev2:{re.escape(ctx.region)}:{ctx.account}:"
        rf"channelGroup/{re.escape(group)}/channel/{re.escape(channel)}"
    )
    assert re.fullmatch(arn_form, first["Arn"]), f"channel ARN has an unexpected form: {first['Arn']!r}"

    partition = first["Arn"].split(":")[1]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OwnAccountIngest",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                "Action": "mediapackagev2:PutObject",
                "Resource": first["Arn"],
            }
        ],
    }
    mp.put_channel_policy(ChannelGroupName=group, ChannelName=channel, Policy=json.dumps(policy))
    held = json.loads(mp.get_channel_policy(ChannelGroupName=group, ChannelName=channel)["Policy"])
    assert held == policy, f"GetChannelPolicy returned {held!r}, expected the policy just put"

    live = mp.get_channel(ChannelGroupName=group, ChannelName=channel)
    assert live["Description"] == "original channel before deletion", (
        f"live channel description was {live.get('Description')!r}"
    )

    listed_by = time.monotonic() + 60
    while True:
        listed = _channel_names(mp, group)
        if channel in listed:
            break
        if time.monotonic() > listed_by:
            raise AssertionError(f"ListChannels never listed the live channel; it held {listed!r}")
        time.sleep(2)

    mp.delete_channel(ChannelGroupName=group, ChannelName=channel)

    deadline = time.monotonic() + 60
    while True:
        try:
            mp.get_channel(ChannelGroupName=group, ChannelName=channel)
        except ClientError as err:
            got = (err.response["Error"]["Code"], err.response["Error"].get("Message", ""))
            break
        if time.monotonic() > deadline:
            raise AssertionError("GetChannel still found the channel 60 s after DeleteChannel")
        time.sleep(2)
    assert got == ("ResourceNotFoundException", NO_CHANNEL), (
        f"GetChannel on the deleted channel answered {got!r}"
    )

    update = _refusal(
        lambda: mp.update_channel(
            ChannelGroupName=group, ChannelName=channel, Description="written after deletion"
        )
    )
    assert update == ("ResourceNotFoundException", NO_CHANNEL), (
        f"UpdateChannel on the deleted channel answered {update!r}"
    )

    names = _channel_names(mp, group)
    assert channel not in names, f"ListChannels still lists the deleted channel among {names!r}"

    second = mp.create_channel(
        ChannelGroupName=group,
        ChannelName=channel,
        Description="replacement channel",
        Tags={"sim2real": CHECK},
    )
    assert second["Arn"] == first["Arn"], (
        f"recreating the name gave ARN {second['Arn']!r}, expected the name's ARN {first['Arn']!r}"
    )
    fresh = mp.get_channel(ChannelGroupName=group, ChannelName=channel)
    assert fresh["Description"] == "replacement channel", (
        f"recreated channel description was {fresh.get('Description')!r}"
    )
    stale_policy = _refusal(
        lambda: mp.get_channel_policy(ChannelGroupName=group, ChannelName=channel)
    )
    assert stale_policy == ("ResourceNotFoundException", NO_POLICY), (
        f"GetChannelPolicy on the recreated channel answered {stale_policy!r}; "
        "the deleted channel's policy must not carry over"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
