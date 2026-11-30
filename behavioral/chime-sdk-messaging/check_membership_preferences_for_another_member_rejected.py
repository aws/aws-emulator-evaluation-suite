"""membership-preferences-for-another-member-rejected."""
from __future__ import annotations

import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "membership-preferences-for-another-member-rejected"
GROUP = "access-control"
SERVICES = ["chime-sdk-messaging"]

# The messaging APIs are not served in every Region; an AppInstance, its users and its channels
# all live in the Region the AppInstance was created in.
_HOME = "us-east-1"
_NOT_YOURS = "Not allowed to update preferences for another app instance user"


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


def _refusal(call):
    """``(code, message)`` of the error ``call()`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _member(ctx, identity, instance_arn, label):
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


def _stored(messaging, channel, user):
    """The preferences the user reads back for their own membership; {} when none are set."""
    return messaging.get_channel_membership_preferences(
        ChannelArn=channel, MemberArn=user, ChimeBearer=user,
    ).get("Preferences", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A member may set only their own channel membership preferences: naming another member is a
    ForbiddenException with its exact message and leaves that member's preferences unset, while
    that member's own identical request is stored."""
    identity = ctx.client("chime-sdk-identity", region=_HOME)
    messaging = ctx.client("chime-sdk-messaging", region=_HOME)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-prefs-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=instance), "NotFoundException"))

    moderator = _member(ctx, identity, instance, "moderator")
    alice = _member(ctx, identity, instance, "alice")
    bob = _member(ctx, identity, instance, "bob")

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-behav-alerts-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))
    for user in (alice, bob):
        messaging.create_channel_membership(
            ChannelArn=channel, MemberArn=user, Type="DEFAULT", ChimeBearer=moderator,
        )

    filtered = {
        "PushNotifications": {
            "AllowNotifications": "FILTERED",
            "FilterRule": json.dumps({"severity": ["page"]}),
        }
    }
    # Positive control: alice sets her own preferences, and they read back as written.
    own = messaging.put_channel_membership_preferences(
        ChannelArn=channel, MemberArn=alice, ChimeBearer=alice, Preferences=filtered,
    )
    assert own["Member"]["Arn"] == alice, "the stored preferences name a different member"
    assert _stored(messaging, channel, alice) == filtered, (
        f"alice's own preferences read back as {_stored(messaging, channel, alice)!r}, "
        f"expected {filtered!r}"
    )

    muted = {"PushNotifications": {"AllowNotifications": "NONE"}}
    code, message = _refusal(lambda: messaging.put_channel_membership_preferences(
        ChannelArn=channel, MemberArn=bob, ChimeBearer=alice, Preferences=muted,
    ))
    assert code == "ForbiddenException", (
        f"setting another member's preferences answered {code!r}, expected 'ForbiddenException'"
    )
    assert message == _NOT_YOURS, (
        f"setting another member's preferences returned the message {message!r}, "
        f"expected {_NOT_YOURS!r}"
    )
    assert _stored(messaging, channel, bob) == {}, (
        f"the refused request still stored preferences for bob: {_stored(messaging, channel, bob)!r}"
    )

    # The legal neighbour: bob sends the same preferences for himself.
    messaging.put_channel_membership_preferences(
        ChannelArn=channel, MemberArn=bob, ChimeBearer=bob, Preferences=muted,
    )
    assert _stored(messaging, channel, bob) == muted, (
        f"bob's own preferences read back as {_stored(messaging, channel, bob)!r}, expected {muted!r}"
    )
    assert _stored(messaging, channel, alice) == filtered, (
        f"bob's request changed alice's preferences to {_stored(messaging, channel, alice)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
