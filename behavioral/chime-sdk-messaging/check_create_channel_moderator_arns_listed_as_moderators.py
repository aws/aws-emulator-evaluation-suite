"""create-channel-moderator-arns-listed-as-moderators."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-channel-moderator-arns-listed-as-moderators"
GROUP = "pagination"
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


def _moderator_arns(messaging, channel, bearer):
    """The moderator ARNs of ``channel``, one per page, following NextToken to the end."""
    arns, token = [], None
    for _ in range(10):
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_moderators(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **extra
        )
        arns.extend(m["Moderator"]["Arn"] for m in page["ChannelModerators"])
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("a channel with a handful of moderators still issued a NextToken")


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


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


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Users named in CreateChannel's ModeratorArns are exactly the channel's listed moderators and
    see it among the channels they moderate; a user named only in MemberArns is not one, and the
    creator, named in neither, is refused the moderator listing."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 60.0))

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-seedmods-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                         "NotFoundException"))

    def user(label):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_undo(lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
                             "NotFoundException"))
        assert re.fullmatch(rf"{re.escape(instance)}/user/sim2real-{label}-[^/]+", arn), (
            f"CreateAppInstanceUser returned an ARN outside its AppInstance: {arn!r}"
        )
        return arn

    creator = user("creator")
    keeper = user("keeper")
    warden = user("warden")
    plain = user("plain")

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-seedmods-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=creator,
        ClientRequestToken=uuid.uuid4().hex,
        ModeratorArns=[keeper, warden],
        MemberArns=[plain],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_undo(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=keeper),
                         "NotFoundException"))
    assert channel.startswith(f"{instance}/channel/"), (
        f"CreateChannel returned an ARN outside its AppInstance: {channel!r}"
    )

    listed = _until(lambda: _moderator_arns(messaging, channel, keeper),
                    lambda arns: {keeper, warden} <= set(arns),
                    "the moderators named at creation were never listed", budget)
    assert len(listed) == len(set(listed)), f"a moderator was listed twice: {listed!r}"
    assert set(listed) == {keeper, warden}, (
        f"ListChannelModerators named {len(set(listed))} users; expected only the two "
        f"named in ModeratorArns, and creator listed={creator in listed}, "
        f"member-only user listed={plain in listed}"
    )

    as_warden = _moderator_arns(messaging, channel, warden)
    assert set(as_warden) == set(listed), (
        "the two seeded moderators read different moderator sets"
    )

    for who, label in ((keeper, "keeper"), (warden, "warden")):
        mine = _until(
            lambda w=who: [c["ChannelSummary"]["ChannelArn"] for c in
                           messaging.list_channels_moderated_by_app_instance_user(
                               ChimeBearer=w, MaxResults=50)["Channels"]],
            lambda arns: channel in arns, f"the {label} never saw the channel it moderates", budget)
        assert mine == [channel], (
            f"the {label} moderates {len(mine)} listed channel(s); expected exactly the new one"
        )

    got = _refusal(lambda: messaging.list_channel_moderators(
        ChannelArn=channel, ChimeBearer=creator))
    assert got == ("ForbiddenException", "You do not have sufficient access to perform this action."), (
        f"the creator, named in neither list, reading the moderators got {got!r}"
    )

    member = messaging.describe_channel_membership(
        ChannelArn=channel, MemberArn=plain, ChimeBearer=keeper
    )["ChannelMembership"]
    assert member["Member"]["Arn"] == plain and member["Type"] == "DEFAULT", (
        f"the member-only user's membership reads Type={member.get('Type')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
