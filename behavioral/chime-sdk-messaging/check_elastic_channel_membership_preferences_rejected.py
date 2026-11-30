"""elastic-channel-membership-preferences-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elastic-channel-membership-preferences-rejected"
GROUP = "data-plane"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1 and a channel lives in its AppInstance's region,
# so the region is pinned by the service, not chosen by the run.
_REGION = "us-east-1"

_PREFS = {"PushNotifications": {"AllowNotifications": "NONE"}}


def _refusal(fn, **kwargs):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _sub_channel_of(messaging, channel, member, budget_s=60.0):
    """The sub-channel an elastic channel placed ``member`` in, once its membership lists it."""
    deadline = time.monotonic() + budget_s
    while True:
        page = messaging.list_channel_memberships_for_app_instance_user(
            AppInstanceUserArn=member, ChimeBearer=member,
        )
        for row in page["ChannelMemberships"]:
            if row["ChannelSummary"]["ChannelArn"] == channel:
                sub = row["AppInstanceUserMembershipSummary"].get("SubChannelId")
                if sub:
                    return sub
        if time.monotonic() > deadline:
            raise AssertionError(f"no sub-channel membership for the member after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A member of an elastic channel cannot read its membership preferences (BadRequestException),
    while the same member stores and reads back preferences on a standard channel.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/elastic-channels.html
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-prefs-"), ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(lambda: identity.delete_app_instance(AppInstanceArn=app))
    host, guest = (
        identity.create_app_instance_user(
            AppInstanceArn=app, AppInstanceUserId=ctx.unique_name(f"sim2real-behav-{role}-"),
            Name=role, ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        for role in ("host", "guest")
    )

    def channel(name, **extra):
        arn = messaging.create_channel(
            AppInstanceArn=app, Name=ctx.unique_name(name), Mode="RESTRICTED",
            Privacy="PRIVATE", ClientRequestToken=uuid.uuid4().hex, ChimeBearer=host,
            Tags=[{"Key": "sim2real", "Value": CHECK}], **extra,
        )["ChannelArn"]
        ctx.on_cleanup(lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=host))
        messaging.batch_create_channel_membership(
            ChannelArn=arn, MemberArns=[guest], ChimeBearer=host,
        )
        return arn

    standard = channel("sim2real-behav-flat-")
    elastic = channel(
        "sim2real-behav-elastic-",
        ElasticChannelConfiguration={"MaximumSubChannels": 2,
                                     "TargetMembershipsPerSubChannel": 2,
                                     "MinimumMembershipPercentage": 10},
    )

    # Positive control: on a standard channel the member's preferences round-trip.
    put = messaging.put_channel_membership_preferences(
        ChannelArn=standard, MemberArn=guest, ChimeBearer=guest, Preferences=_PREFS,
    )
    assert put["Preferences"] == _PREFS, f"PutChannelMembershipPreferences echoed {put!r}"
    read = messaging.get_channel_membership_preferences(
        ChannelArn=standard, MemberArn=guest, ChimeBearer=guest,
    )
    assert read.get("Preferences") == _PREFS, (
        f"the standard channel's preferences read back as {read.get('Preferences')!r}, "
        f"expected {_PREFS!r}"
    )

    # The member really is in the elastic channel: it holds a sub-channel there.
    sub = _sub_channel_of(messaging, elastic, guest)
    subs = messaging.list_sub_channels(ChannelArn=elastic, ChimeBearer=host)["SubChannels"]
    assert sub in [s["SubChannelId"] for s in subs], (
        f"the member's sub-channel is not among the {len(subs)} the elastic channel lists"
    )

    expected = ("BadRequestException", "Elastic channels do not support membership preferences")
    got = _refusal(messaging.get_channel_membership_preferences,
                   ChannelArn=elastic, MemberArn=guest, ChimeBearer=guest)
    assert got == expected, f"GetChannelMembershipPreferences on an elastic channel got {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
