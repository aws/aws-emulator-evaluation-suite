"""membership-preferences-invalid-filter-rule-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "membership-preferences-invalid-filter-rule-rejected"
GROUP = "preferences"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served from us-east-1 and eu-central-1 only.
_REGION = "us-east-1"
_NOT_JSON = "not json"
_NOT_JSON_MESSAGE = (
    "Filter rule is invalid: Unrecognized token 'not': was expecting (JSON String, Number, "
    "Array, Object or token 'null', 'true' or 'false')."
)
# A message-attribute filter in the documented push-notification filter syntax.
_VALID_RULE = json.dumps({"priority": ["urgent"]})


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
    """``(code, message, status)`` of the error ``call()`` raises; a success raises instead."""
    try:
        got = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A member's FILTERED push preference whose FilterRule is not JSON is refused with a 400
    BadRequestException and the parser's exact message, the stored preference stays as it was,
    and the same call with a JSON filter rule is stored and read back.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-prefs-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app),
                             "NotFoundException"))

    def new_user(role: str) -> str:
        return identity.create_app_instance_user(
            AppInstanceArn=app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]

    host = new_user("host")
    member = new_user("member")
    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name="preferences",
        Mode="RESTRICTED",
        Privacy="PUBLIC",
        ChimeBearer=host,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=host),
                             "NotFoundException"))
    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=member, Type="DEFAULT", ChimeBearer=host
    )
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel_membership(ChannelArn=channel, MemberArn=member,
                                                    ChimeBearer=host),
        "NotFoundException"))

    def put(push):
        return messaging.put_channel_membership_preferences(
            ChannelArn=channel, MemberArn=member, ChimeBearer=member,
            Preferences={"PushNotifications": push},
        )

    def stored():
        return messaging.get_channel_membership_preferences(
            ChannelArn=channel, MemberArn=member, ChimeBearer=member
        )["Preferences"]["PushNotifications"]

    def settle(want, what):
        deadline = time.monotonic() + 30
        got = stored()
        while got != want and time.monotonic() < deadline:
            time.sleep(2)
            got = stored()
        assert got == want, f"{what}: the stored push preference is {got!r}, expected {want!r}"

    put({"AllowNotifications": "NONE"})
    settle({"AllowNotifications": "NONE"}, "after setting NONE")

    got = _refusal(lambda: put({"AllowNotifications": "FILTERED", "FilterRule": _NOT_JSON}))
    assert got == ("BadRequestException", _NOT_JSON_MESSAGE, 400), (
        f"a FilterRule that is not JSON answered {got!r}, expected "
        f"('BadRequestException', {_NOT_JSON_MESSAGE!r}, 400)"
    )
    settle({"AllowNotifications": "NONE"}, "after the refused update")

    echoed = put({"AllowNotifications": "FILTERED", "FilterRule": _VALID_RULE})
    want = {"AllowNotifications": "FILTERED", "FilterRule": _VALID_RULE}
    assert echoed["Preferences"]["PushNotifications"] == want, (
        f"the accepted update echoed {echoed['Preferences']['PushNotifications']!r}"
    )
    settle(want, "after the JSON filter rule")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
