"""channel-tags-merge-overwrite-and-untag."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "channel-tags-merge-overwrite-and-untag"
GROUP = "tagging"
SERVICES = ["chime-sdk-messaging"]

# The messaging API is offered only in us-east-1 and eu-central-1, and a channel is reachable only
# through the Region of the AppInstance holding it, so the Region belongs to the service.
_REGION = "us-east-1"


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and re-raises every error except the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _until(read, ok, what, budget_s):
    """Re-read until ``ok`` accepts the value; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags given to CreateChannel are listed for the channel; TagResource overwrites an existing
    key and adds a new one without dropping the rest, and UntagResource removes only the keys named."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 60.0))

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-chtags-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                         "NotFoundException"))

    owner = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-tagowner-"),
        Name="tag-owner",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner),
                         "NotFoundException"))

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-chtags-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK},
              {"Key": "team", "Value": "north"},
              {"Key": "tier", "Value": "bronze"}],
    )["ChannelArn"]
    ctx.on_cleanup(_undo(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=owner),
                         "NotFoundException"))
    assert channel.startswith(f"{instance}/channel/"), (
        f"CreateChannel returned an ARN outside its AppInstance: {channel!r}"
    )

    def read():
        return {t["Key"]: t["Value"] for t in
                messaging.list_tags_for_resource(ResourceARN=channel)["Tags"]}

    initial = {"sim2real": CHECK, "team": "north", "tier": "bronze"}
    first = _until(read, lambda t: t == initial,
                   "the tags given at creation were never listed exactly", budget)
    assert first["team"] == "north" and first["tier"] == "bronze", (
        f"the tags given at creation read {first!r}, expected {initial!r}"
    )

    messaging.tag_resource(ResourceARN=channel, Tags=[
        {"Key": "tier", "Value": "gold"},
        {"Key": "owner", "Value": "messaging"},
    ])
    merged = {"sim2real": CHECK, "team": "north", "tier": "gold", "owner": "messaging"}
    after_tag = _until(read, lambda t: t == merged,
                       "TagResource never produced the merged tag set", budget)
    assert after_tag["tier"] == "gold" and after_tag["team"] == "north", (
        f"after TagResource the tags read {after_tag!r}, expected {merged!r}"
    )

    messaging.untag_resource(ResourceARN=channel, TagKeys=["team", "owner"])
    remaining = {"sim2real": CHECK, "tier": "gold"}
    after_untag = _until(read, lambda t: t == remaining,
                         "UntagResource never left exactly the keys it did not name", budget)
    assert "team" not in after_untag and after_untag["tier"] == "gold", (
        f"after UntagResource the tags read {after_untag!r}, expected {remaining!r}"
    )

    described = messaging.describe_channel(ChannelArn=channel, ChimeBearer=owner)["Channel"]
    assert described["ChannelArn"] == channel, (
        "the tagged channel no longer describes under its own ARN"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
