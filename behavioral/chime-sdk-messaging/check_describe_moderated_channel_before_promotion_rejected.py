"""describe-moderated-channel-before-promotion-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-moderated-channel-before-promotion-rejected"
GROUP = "moderation"
SERVICES = ["chime-sdk-messaging"]

# The messaging API is offered only in us-east-1 and eu-central-1, and a channel is reachable only
# through the Region of the AppInstance holding it, so the Region belongs to the service.
_REGION = "us-east-1"
_METADATA = "sim2real-moderated-metadata"


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and re-raises every error except the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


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


def _attempt(fn):
    """``("ok", answer)`` or ``("refused", (code, message))`` for one call of ``fn``."""
    try:
        return "ok", fn()
    except ClientError as exc:
        return "refused", (exc.response["Error"]["Code"], exc.response["Error"]["Message"])


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """DescribeChannelModeratedByAppInstanceUser refuses a member who is not a moderator with
    ForbiddenException, serves the channel's summary once that member is promoted, and refuses it
    again after the demotion."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 60.0))

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modview-"),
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

    owner = user("owner")
    candidate = user("candidate")
    name = ctx.unique_name("sim2real-modview-ch-")
    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=name,
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        Metadata=_METADATA,
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_undo(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=owner),
                         "NotFoundException"))
    assert channel.startswith(f"{instance}/channel/"), (
        f"CreateChannel returned an ARN outside its AppInstance: {channel!r}"
    )
    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=candidate, Type="DEFAULT", ChimeBearer=owner
    )

    def describe(who):
        return messaging.describe_channel_moderated_by_app_instance_user(
            ChannelArn=channel, AppInstanceUserArn=who, ChimeBearer=who
        )["Channel"]["ChannelSummary"]

    expected = (channel, name, "RESTRICTED", "PRIVATE", _METADATA)

    def shown(summary):
        return (summary["ChannelArn"], summary["Name"], summary["Mode"], summary["Privacy"],
                summary.get("Metadata"))

    control = _until(lambda: _attempt(lambda: describe(owner)), lambda r: r[0] == "ok",
                     "the creating moderator was never served its channel", budget)[1]
    assert shown(control) == expected, (
        f"the creator's moderated-channel summary reads {shown(control)!r}, expected {expected!r}"
    )

    denied = ("ForbiddenException", "You do not have sufficient access to perform this action.")
    got = _refusal(lambda: describe(candidate))
    assert got == denied, f"a member not yet promoted describing the channel got {got!r}"
    unlisted = messaging.list_channels_moderated_by_app_instance_user(
        ChimeBearer=candidate, MaxResults=50
    )["Channels"]
    assert unlisted == [], (
        f"a member who moderates nothing lists {len(unlisted)} moderated channel(s)"
    )

    messaging.create_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=candidate, ChimeBearer=owner
    )
    promoted = _until(lambda: _attempt(lambda: describe(candidate)), lambda r: r[0] == "ok",
                      "the promoted member was never served the channel", budget)[1]
    assert shown(promoted) == expected, (
        f"the promoted member's summary reads {shown(promoted)!r}, expected {expected!r}"
    )
    listed = _until(
        lambda: [c["ChannelSummary"]["ChannelArn"] for c in
                 messaging.list_channels_moderated_by_app_instance_user(
                     ChimeBearer=candidate, MaxResults=50)["Channels"]],
        lambda arns: channel in arns, "the promoted member's moderated list never showed it",
        budget)
    assert listed == [channel], f"the promoted member lists {len(listed)} moderated channel(s)"

    messaging.delete_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=candidate, ChimeBearer=owner
    )
    again = _until(lambda: _attempt(lambda: describe(candidate)), lambda r: r[0] == "refused",
                   "the demoted member kept being served the channel", budget)[1]
    assert again == denied, f"the demoted member describing the channel got {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
