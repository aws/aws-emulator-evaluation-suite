"""list-sub-channels-counts-elastic-members."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sub-channels-counts-elastic-members"
GROUP = "elastic-channel"
SERVICES = ["chime-sdk-messaging"]

# Elastic channels are offered only in us-east-1, and a channel lives in the Region of the
# AppInstance that owns it.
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


def _sub_channels(messaging, channel, bearer) -> dict:
    """SubChannelId -> MembershipCount across every page, one sub-channel per page."""
    counts, token = {}, None
    for _ in range(20):
        page = messaging.list_sub_channels(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=1,
            **({"NextToken": token} if token else {}),
        )
        assert page["ChannelArn"] == channel, "ListSubChannels answered for a different channel"
        for sub in page["SubChannels"]:
            sub_id = sub["SubChannelId"]
            assert isinstance(sub_id, str) and re.fullmatch(r"[-_a-zA-Z0-9]{1,128}", sub_id), (
                f"a listed SubChannelId has an undocumented shape: {sub_id!r}"
            )
            assert sub_id not in counts, f"sub-channel listed twice: {counts!r}"
            counts[sub_id] = sub["MembershipCount"]
        token = page.get("NextToken")
        if not token:
            return counts
    raise AssertionError("ListSubChannels never reached a page without a NextToken")


def _placement(messaging, channel, user):
    """The SubChannelId the user's own membership listing reports for ``channel``."""
    token = None
    for _ in range(20):
        page = messaging.list_channel_memberships_for_app_instance_user(
            ChimeBearer=user, AppInstanceUserArn=user, **({"NextToken": token} if token else {})
        )
        for row in page["ChannelMemberships"]:
            if row["ChannelSummary"]["ChannelArn"] == channel:
                return row["AppInstanceUserMembershipSummary"].get("SubChannelId")
        token = page.get("NextToken")
        if not token:
            raise AssertionError("the member's own listing does not include the elastic channel")
    raise AssertionError("the member's own listing never reached a page without a NextToken")


def _check_arn(arn: str, pattern: str, what: str) -> None:
    assert re.fullmatch(pattern, arn), f"the {what} ARN has an undocumented shape: {arn!r}"


def _settle(messaging, channel, bearer, holds, what) -> dict:
    counts = _sub_channels(messaging, channel, bearer)
    for _ in range(20):
        if holds(counts):
            return counts
        time.sleep(2)
        counts = _sub_channels(messaging, channel, bearer)
    raise AssertionError(f"{what}; last listing was {counts!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListSubChannels lists the sub-channel an elastic channel placed a new member in, counts each
    regular member it holds, and drops the count when a member leaves."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-elastic-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    _check_arn(instance, rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}"
               r":app-instance/[0-9a-f][0-9a-f-]*", "AppInstance")
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    people = []
    for role in ("moderator", "fan-a", "fan-b"):
        user_id = ctx.unique_name(f"sim2real-elastic-{role}-")
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=user_id,
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        _check_arn(arn, rf"{re.escape(instance)}/user/{re.escape(user_id)}", role)
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        people.append(arn)
    moderator, fan_a, fan_b = people

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-elastic-stage-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
        ElasticChannelConfiguration={
            "MaximumSubChannels": 2,
            "TargetMembershipsPerSubChannel": 2,
            "MinimumMembershipPercentage": 1,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    _check_arn(channel, rf"{re.escape(instance)}/channel/[0-9a-f][0-9a-f-]*", "elastic channel")
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))

    # The service, not the caller, picks the sub-channel: the one that counts the member is it.
    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=fan_a, Type="DEFAULT", ChimeBearer=moderator
    )
    one = _settle(messaging, channel, moderator, lambda c: sum(c.values()) == 1,
                  "no sub-channel ever counted the first member")
    first = [sub for sub, n in one.items() if n == 1]
    assert len(first) == 1, f"one regular member, but the sub-channels count {one!r}"
    first = first[0]
    own = _placement(messaging, channel, fan_a)
    assert own == first, (
        f"the member's own listing places it in {own!r}, ListSubChannels in {first!r}"
    )

    # Two members fit the target size, so the second joins the sub-channel that has room.
    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=fan_b, Type="DEFAULT", ChimeBearer=moderator
    )
    two = _settle(messaging, channel, moderator, lambda c: c.get(first) == 2,
                  "the shared sub-channel never counted both members")
    assert sum(two.values()) == 2, f"two regular members, but the sub-channels count {two!r}"
    assert _placement(messaging, channel, fan_b) == first, (
        "the second member's own listing names another sub-channel than the one counting it"
    )

    messaging.delete_channel_membership(
        ChannelArn=channel, MemberArn=fan_a, ChimeBearer=moderator
    )
    back = _settle(messaging, channel, moderator, lambda c: c.get(first) == 1,
                   "the sub-channel kept counting the member who left")
    assert sum(back.values()) == 1, f"one member remains, but the sub-channels count {back!r}"
    stays = _placement(messaging, channel, fan_b)
    assert stays == first, (
        f"the remaining member's own listing places it in {stays!r}, not the sub-channel "
        f"{first!r} that still counts one member"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
