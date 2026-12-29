"""channel-policy-replace-then-delete-round-trip."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-policy-replace-then-delete-round-trip"
GROUP = "channel-policy"
SERVICES = ["mediatailor"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _gone(ctx, fn):
    """(code, message) ``fn`` raises once a delete has reached it, polled within a bounded wait."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    while True:
        try:
            answer = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable after its delete: {answer!r}")
        time.sleep(2)


def _document(sid: str, principal: str, channel_arn: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"AWS": principal},
            "Action": "mediatailor:GetManifest",
            "Resource": channel_arn,
        }],
    }


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """PutChannelPolicy stores the document GetChannelPolicy returns, a second put replaces it
    whole, and after DeleteChannelPolicy the read answers NotFoundException.
    """
    mt = ctx.client("mediatailor")
    channel = ctx.unique_name("sim2real-mt-polch-")

    created = mt.create_channel(
        ChannelName=channel, PlaybackMode="LOOP", Tier="BASIC",
        Outputs=[{"ManifestName": "main", "SourceGroup": "hls",
                  "HlsPlaylistSettings": {"ManifestWindowSeconds": 60}}],
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda n=channel: mt.delete_channel(ChannelName=n),
                             "NotFoundException"))
    channel_arn = created["Arn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:mediatailor:{re.escape(ctx.region)}:{ctx.account}:channel/"
        rf"{re.escape(channel)}",
        channel_arn,
    ), f"CreateChannel returned an ARN of unexpected shape: {channel_arn!r}"
    partition = channel_arn.split(":")[1]
    principal = f"arn:{partition}:iam::{ctx.account}:root"

    code, message = _refusal(lambda: mt.get_channel_policy(ChannelName=channel))
    assert code == "NotFoundException", f"a channel with no policy answered {code}: {message!r}"
    assert message == f"Policy does not exist for channel: {channel}", (
        f"unexpected not-found message {message!r}"
    )

    first = _document("ReadManifestOwnAccount", principal, channel_arn)
    mt.put_channel_policy(ChannelName=channel, Policy=json.dumps(first))
    ctx.on_cleanup(_teardown(lambda n=channel: mt.delete_channel_policy(ChannelName=n),
                             "NotFoundException"))
    stored = json.loads(mt.get_channel_policy(ChannelName=channel)["Policy"])
    assert stored == first, f"GetChannelPolicy returned {stored!r}, expected {first!r}"

    second = _document("ReadManifestReplaced", principal, channel_arn)
    mt.put_channel_policy(ChannelName=channel, Policy=json.dumps(second))
    replaced = json.loads(mt.get_channel_policy(ChannelName=channel)["Policy"])
    assert replaced == second, f"after a second put GetChannelPolicy returned {replaced!r}"

    mt.delete_channel_policy(ChannelName=channel)
    code, message = _gone(ctx, lambda: mt.get_channel_policy(ChannelName=channel))
    assert code == "NotFoundException", f"reading a deleted channel policy gave {code}: {message!r}"
    assert message == f"Policy does not exist for channel: {channel}", (
        f"unexpected not-found message {message!r}"
    )
    assert mt.describe_channel(ChannelName=channel)["ChannelName"] == channel, (
        "deleting the channel policy removed the channel"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
