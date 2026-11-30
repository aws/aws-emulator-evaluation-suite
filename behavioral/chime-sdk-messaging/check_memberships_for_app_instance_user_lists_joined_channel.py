"""memberships-for-app-instance-user-lists-joined-channel."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memberships-for-app-instance-user-lists-joined-channel"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Amazon Chime SDK messaging is served in us-east-1 and not in us-west-2; a channel lives in the
# Region of the AppInstance that owns it.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _instance_arn_shape(arn: str, account: str) -> None:
    """An AppInstance ARN names chime, the Region it was created in and the caller's account."""
    pattern = rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(account)}:app-instance/[0-9a-f][0-9a-f-]*"
    assert re.fullmatch(pattern, arn), f"the AppInstance ARN has an undocumented shape: {arn!r}"


def _joined(messaging, user) -> dict:
    """Every membership the user lists as its own bearer, keyed by channel ARN, one per page."""
    rows, token = {}, None
    for _ in range(50):
        page = messaging.list_channel_memberships_for_app_instance_user(
            ChimeBearer=user, AppInstanceUserArn=user, MaxResults=1,
            **({"NextToken": token} if token else {}),
        )
        for row in page["ChannelMemberships"]:
            arn = row["ChannelSummary"]["ChannelArn"]
            assert arn not in rows, f"paging listed one channel membership twice: {len(rows)} seen"
            rows[arn] = row
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError("the membership listing never reached a page without a NextToken")


def _until(read, holds, what):
    value = read()
    for _ in range(20):
        if holds(value):
            return value
        time.sleep(2)
        value = read()
    raise AssertionError(f"{what}; last read had {len(value)} channel(s)")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A user's ListChannelMembershipsForAppInstanceUser gains a channel once the user is added to
    it, summarised as that channel with a DEFAULT membership, and loses it once the user leaves."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-mfu-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    _instance_arn_shape(instance, ctx.account)
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    users = {}
    for role in ("host", "guest"):
        user_id = ctx.unique_name(f"sim2real-mfu-{role}-")
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=user_id,
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        assert arn == f"{instance}/user/{user_id}", (
            f"the {role} ARN is not the AppInstance ARN followed by /user/ and its id: {arn!r}"
        )
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        users[role] = arn
    host, guest = users["host"], users["guest"]

    name = ctx.unique_name("sim2real-mfu-room-")
    channels = []
    for label in (name, ctx.unique_name("sim2real-mfu-lobby-")):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=label,
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            Metadata="room=blue",
            ChimeBearer=host,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        assert re.fullmatch(rf"{re.escape(instance)}/channel/[0-9a-f][0-9a-f-]*", arn), (
            f"a channel ARN is not the AppInstance ARN followed by /channel/ and an id: {arn!r}"
        )
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=host),
            "NotFoundException"))
        channels.append(arn)
    room, lobby = channels

    # The creator is a member of both channels: the listing itself works before the guest joins.
    hosted = _until(lambda: _joined(messaging, host), lambda v: set(v) == set(channels),
                    "the creator's membership listing never showed exactly its two channels")
    assert sorted(hosted) == sorted(channels), f"the creator lists {len(hosted)} channel(s)"
    assert _joined(messaging, guest) == {}, "a user who joined nothing already lists a membership"

    messaging.create_channel_membership(
        ChannelArn=room, MemberArn=guest, Type="DEFAULT", ChimeBearer=host
    )
    listed = _until(lambda: _joined(messaging, guest), lambda v: room in v,
                    "the guest's listing never showed the channel it was added to")
    assert list(listed) == [room], (
        f"the guest lists {len(listed)} channel(s); lobby listed={lobby in listed!r}"
    )
    summary = listed[room]["ChannelSummary"]
    assert (summary["Name"], summary["Mode"], summary["Privacy"], summary["Metadata"]) == (
        name, "RESTRICTED", "PRIVATE", "room=blue"
    ), f"the listed channel summary does not describe the joined channel: {summary!r}"
    own = listed[room]["AppInstanceUserMembershipSummary"]
    assert own["Type"] == "DEFAULT", f"the listed membership type is {own.get('Type')!r}"

    described = messaging.describe_channel_membership_for_app_instance_user(
        ChannelArn=room, AppInstanceUserArn=guest, ChimeBearer=guest
    )["ChannelMembership"]
    assert described["ChannelSummary"]["ChannelArn"] == room, (
        "DescribeChannelMembershipForAppInstanceUser names a different channel than the listing"
    )
    assert described["AppInstanceUserMembershipSummary"]["Type"] == "DEFAULT", (
        f"the described membership type is {described['AppInstanceUserMembershipSummary']!r}"
    )

    messaging.delete_channel_membership(ChannelArn=room, MemberArn=guest, ChimeBearer=host)
    left = _until(lambda: _joined(messaging, guest), lambda v: room not in v,
                  "the guest still lists the channel it was removed from")
    assert left == {}, f"after leaving, the guest still lists {len(left)} channel(s)"
    assert set(_joined(messaging, host)) == set(channels), (
        "removing the guest changed the creator's own membership listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
