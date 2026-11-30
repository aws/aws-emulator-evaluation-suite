"""list-moderated-channels-of-another-user-without-admin-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-moderated-channels-of-another-user-without-admin-rejected"
GROUP = "access-control"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging has no us-west-2 endpoint; us-east-1 hosts AppInstances and their channels.
_REGION = "us-east-1"
_DENIED = ("ForbiddenException", "You do not have sufficient access to perform this action.")
# A new AppInstanceAdmin's rights reach the messaging API after a short propagation delay.
_ADMIN_WAIT_S = 90


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_arn(what, arn, pattern, shape):
    """Assert ``arn`` matches its documented ``pattern``; a mismatch names the shape, not the value."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"{what} returned an ARN of {len(arn or '')} characters, expected the shape {shape}"
    )


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _names(page):
    return sorted(c["ChannelSummary"]["Name"] for c in page["Channels"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A plain user asking which channels another user moderates gets ForbiddenException while its
    own listing works; once it is an AppInstanceAdmin the identical request lists those channels.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modscope-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    _assert_arn("CreateAppInstance", instance,
                rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}:app-instance/[^/]+",
                "arn:aws:chime:<region>:<account>:app-instance/<id>")

    people = {}
    for label in ("asker", "steward"):
        user_id = ctx.unique_name(f"sim2real-{label}-")
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=user_id,
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        _assert_arn("CreateAppInstanceUser", arn,
                    rf"{re.escape(instance)}/user/{re.escape(user_id)}",
                    "<app-instance arn>/user/<AppInstanceUserId>")
        people[label] = arn
    asker, steward = people["asker"], people["steward"]

    for owner, name in ((asker, "sim2real-asker-room"), (steward, "sim2real-steward-room")):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=name,
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn, o=owner: messaging.delete_channel(ChannelArn=a, ChimeBearer=o),
            "NotFoundException"))
        _assert_arn("CreateChannel", arn, rf"{re.escape(instance)}/channel/[^/]+",
                    "<app-instance arn>/channel/<id>")

    own = messaging.list_channels_moderated_by_app_instance_user(ChimeBearer=asker)
    assert _names(own) == ["sim2real-asker-room"], (
        f"the asker's own moderated listing named {_names(own)!r}, expected its one channel"
    )

    def ask_about_steward():
        return messaging.list_channels_moderated_by_app_instance_user(
            AppInstanceUserArn=steward, ChimeBearer=asker
        )

    got = _refusal(ask_about_steward)
    assert got == _DENIED, (
        f"a plain user listing another user's channels got {got!r}, not {_DENIED!r}"
    )

    identity.create_app_instance_admin(AppInstanceAdminArn=asker, AppInstanceArn=instance)
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance_admin(AppInstanceAdminArn=asker,
                                                   AppInstanceArn=instance),
        "NotFoundException"))

    started = time.monotonic()
    deadline = started + min(_ADMIN_WAIT_S, max(ctx.time_left() - 30, 10))
    granted = None
    while granted is None:
        try:
            granted = ask_about_steward()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the identical request was still Forbidden "
                    f"{time.monotonic() - started:.0f}s after the asker became an AppInstanceAdmin"
                ) from exc
            time.sleep(2)
    assert _names(granted) == ["sim2real-steward-room"], (
        f"as an admin the asker saw the steward moderating {_names(granted)!r}, "
        f"expected ['sim2real-steward-room']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
