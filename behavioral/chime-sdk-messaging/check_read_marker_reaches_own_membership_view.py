"""read-marker-reaches-own-membership-view."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-marker-reaches-own-membership-view"
GROUP = "read-state"
SERVICES = ["chime-sdk-messaging"]

# The messaging APIs are not served in every Region; an AppInstance, its users and its channels
# all live in the Region the AppInstance was created in.
_HOME = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _new_user(ctx, identity, instance_arn, label):
    arn = identity.create_app_instance_user(
        AppInstanceArn=instance_arn,
        AppInstanceUserId=ctx.unique_name(f"sim2real-behav-{label}-"),
        Name=label,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance_user(AppInstanceUserArn=arn), "NotFoundException"))
    return arn


def _own_summary(messaging, channel, user):
    """The user's own membership summary of ``channel``, read with the user as bearer."""
    return messaging.describe_channel_membership_for_app_instance_user(
        ChannelArn=channel, AppInstanceUserArn=user, ChimeBearer=user,
    )["ChannelMembership"]["AppInstanceUserMembershipSummary"]


def _marker_once_set(messaging, channel, user, budget_s=30.0):
    deadline = time.monotonic() + budget_s
    while True:
        summary = _own_summary(messaging, channel, user)
        if "ReadMarkerTimestamp" in summary or time.monotonic() > deadline:
            return summary
        time.sleep(1)


def _channels_of(messaging, user):
    """Every channel membership the user's own listing reports, keyed by channel ARN."""
    found, token = {}, None
    while True:
        page = messaging.list_channel_memberships_for_app_instance_user(
            AppInstanceUserArn=user, ChimeBearer=user, MaxResults=10,
            **({"NextToken": token} if token else {}),
        )
        for item in page["ChannelMemberships"]:
            found[item["ChannelSummary"]["ChannelArn"]] = item
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateChannelReadMarker records a read marker no earlier than the last message on the
    caller's own membership, both views of that membership report it, and another member's
    membership in the same channel stays without one."""
    identity = ctx.client("chime-sdk-identity", region=_HOME)
    messaging = ctx.client("chime-sdk-messaging", region=_HOME)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-readmark-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=instance), "NotFoundException"))

    host = _new_user(ctx, identity, instance, "host")
    reader = _new_user(ctx, identity, instance, "reader")
    lurker = _new_user(ctx, identity, instance, "lurker")

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-behav-room-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=host,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=host), "NotFoundException"))

    batch = messaging.batch_create_channel_membership(
        ChannelArn=channel, MemberArns=[reader, lurker], Type="DEFAULT", ChimeBearer=host,
    )
    added = sorted(m["Arn"] for m in batch["BatchChannelMemberships"]["Members"])
    assert added == sorted([reader, lurker]), (
        f"BatchCreateChannelMembership added {len(added)} member(s), expected the 2 invited users"
    )
    assert batch.get("Errors", []) == [], f"the batch add reported errors: {batch['Errors']!r}"

    sent = messaging.send_channel_message(
        ChannelArn=channel, Content="welcome to the room", Type="STANDARD",
        Persistence="PERSISTENT", ClientRequestToken=uuid.uuid4().hex, ChimeBearer=host,
    )
    posted_at = messaging.get_channel_message(
        ChannelArn=channel, MessageId=sent["MessageId"], ChimeBearer=host,
    )["ChannelMessage"]["CreatedTimestamp"]

    before = _own_summary(messaging, channel, reader)
    assert "ReadMarkerTimestamp" not in before, (
        f"the reader's membership carried a read marker before any was set: {before!r}"
    )

    marked = messaging.update_channel_read_marker(ChannelArn=channel, ChimeBearer=reader)
    assert marked["ChannelArn"] == channel, "UpdateChannelReadMarker answered for another channel"

    after = _marker_once_set(messaging, channel, reader)
    assert "ReadMarkerTimestamp" in after, (
        f"the reader's membership still has no read marker after UpdateChannelReadMarker: {after!r}"
    )
    assert after["ReadMarkerTimestamp"] >= posted_at, (
        f"the read marker {after['ReadMarkerTimestamp']!r} is earlier than the message it follows, "
        f"posted at {posted_at!r}"
    )
    assert after["Type"] == "DEFAULT", f"the reader's membership type became {after['Type']!r}"

    listed = _channels_of(messaging, reader)
    assert channel in listed, (
        f"the reader's own membership listing has {len(listed)} channel(s) but not the joined one"
    )
    listed_summary = listed[channel]["AppInstanceUserMembershipSummary"]
    assert listed_summary.get("ReadMarkerTimestamp") == after["ReadMarkerTimestamp"], (
        f"the membership listing reports read marker {listed_summary.get('ReadMarkerTimestamp')!r}, "
        f"the membership read reports {after['ReadMarkerTimestamp']!r}"
    )

    untouched = _own_summary(messaging, channel, lurker)
    assert "ReadMarkerTimestamp" not in untouched, (
        f"a member who never marked the channel read has a read marker: {untouched!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
