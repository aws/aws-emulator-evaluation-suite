"""tag-resource-on-deleted-channel-arn-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resource-on-deleted-channel-arn-rejected"
GROUP = "state"
SERVICES = ["mediapackage"]


def _refused(fn):
    """(Error.Code, Error.Message) of a refused call; raise when the call succeeds."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded with {out!r}")


def _delete_if_present(mp, channel_id):
    """Delete the channel; NotFoundException means already deleted."""
    try:
        mp.delete_channel(Id=channel_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _poll_tags(mp, arn, expected, budget_s):
    """Read ListTagsForResource until it equals ``expected``; raise with the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = mp.list_tags_for_resource(ResourceArn=arn).get("Tags", {})
        if seen == expected:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListTagsForResource read {seen!r}, expected {expected!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TagResource tags a live channel's Arn, but once the channel is deleted the same call on its
    Arn is refused and ListTagsForResource no longer serves tags for it."""
    mp = ctx.client("mediapackage")
    channel_id = ctx.unique_name("sim2real-mptag-")
    created = mp.create_channel(Id=channel_id, Tags={"sim2real": "tag-dead-arn"})
    ctx.on_cleanup(lambda cid=channel_id: _delete_if_present(mp, cid))
    arn = created["Arn"]
    arn_form = rf"arn:aws[a-z-]*:mediapackage:{re.escape(ctx.region)}:{ctx.account}:channels/[0-9a-f]{{32}}"
    assert re.fullmatch(arn_form, arn), (
        f"CreateChannel answered an Arn of length {len(arn)} not in the channels/<32 hex> form"
    )

    mp.tag_resource(ResourceArn=arn, Tags={"color": "teal"})
    _poll_tags(mp, arn, {"sim2real": "tag-dead-arn", "color": "teal"}, 30.0)

    mp.delete_channel(Id=channel_id)
    deadline = time.monotonic() + 60.0
    while True:
        try:
            mp.describe_channel(Id=channel_id)
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "NotFoundException", (
                f"DescribeChannel after delete answered {exc.response['Error']!r}"
            )
            break
        if time.monotonic() > deadline:
            raise AssertionError("DescribeChannel still served the channel 60s after DeleteChannel")
        time.sleep(2)

    got = _refused(lambda: mp.tag_resource(ResourceArn=arn, Tags={"late": "yes"}))
    assert got == ("NotFoundException", "Resource was not found"), (
        f"TagResource on the deleted Arn answered {got!r}"
    )
    listed = _refused(lambda: mp.list_tags_for_resource(ResourceArn=arn))
    assert listed == ("NotFoundException", "Resource was not found"), (
        f"ListTagsForResource on the deleted Arn answered {listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
