"""list-channels-unissued-next-token-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging has no us-west-2 endpoint; us-east-1 hosts AppInstances and their channels.
_REGION = "us-east-1"
_FORGED_TOKEN = "c2ltMnJlYWwtdG9rZW4tbmV2ZXItaXNzdWVk"
# The message ends in an internal schema number that may change; it is graded as <n>.
_EXPECTED_MESSAGE = (
    "Pagination token exception in operation 'ListChannels': invalid payload wrapping schema <n>"
)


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListChannels follows the NextToken it issued to the second public channel, and refuses a
    token it never issued with ValidationException and its pagination-token message.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-lcnt-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    _assert_arn("CreateAppInstance", instance,
                rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}:app-instance/[^/]+",
                "arn:aws:chime:<region>:<account>:app-instance/<id>")

    member_id = ctx.unique_name("sim2real-lister-")
    member = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=member_id,
        Name="lister",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=member),
                             "NotFoundException"))
    _assert_arn("CreateAppInstanceUser", member,
                rf"{re.escape(instance)}/user/{re.escape(member_id)}",
                "<app-instance arn>/user/<AppInstanceUserId>")

    created = []
    for label in ("first", "second"):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=f"sim2real-{label}",
            Mode="UNRESTRICTED",
            Privacy="PUBLIC",
            ChimeBearer=member,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=member),
            "NotFoundException"))
        _assert_arn("CreateChannel", arn, rf"{re.escape(instance)}/channel/[^/]+",
                    "<app-instance arn>/channel/<id>")
        created.append(arn)

    first = messaging.list_channels(AppInstanceArn=instance, ChimeBearer=member, MaxResults=1)
    assert len(first["Channels"]) == 1, (
        f"MaxResults=1 returned {len(first['Channels'])} channels, expected exactly 1"
    )
    issued = first.get("NextToken")
    assert issued, "a first page of one out of two public channels carried no NextToken"
    second = messaging.list_channels(
        AppInstanceArn=instance, ChimeBearer=member, MaxResults=1, NextToken=issued
    )
    seen = [c["ChannelArn"] for c in first["Channels"] + second["Channels"]]
    assert sorted(seen) == sorted(created), (
        f"the issued NextToken led to {len(seen)} channel(s) covering "
        f"{len(set(seen) & set(created))} of the 2 created, expected each exactly once"
    )

    code, message = _refusal(lambda: messaging.list_channels(
        AppInstanceArn=instance, ChimeBearer=member, MaxResults=1, NextToken=_FORGED_TOKEN
    ))
    shown = re.sub(r"(?<=schema )\d+$", "<n>", message or "")
    assert (code, shown) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"a NextToken ListChannels never issued answered {code!r} {message!r}, expected "
        f"ValidationException {_EXPECTED_MESSAGE!r}"
    )

    again = messaging.list_channels(
        AppInstanceArn=instance, ChimeBearer=member, MaxResults=1, NextToken=issued
    )
    assert [c["ChannelArn"] for c in again["Channels"]] == [
        c["ChannelArn"] for c in second["Channels"]
    ], "after the refused token, the issued NextToken no longer led to the same second page"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
