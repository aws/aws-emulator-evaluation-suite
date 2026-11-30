"""list-channels-malformed-app-instance-arn-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-malformed-app-instance-arn-rejected"
GROUP = "channels"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served from us-east-1 and eu-central-1 only.
_REGION = "us-east-1"
# Matches the modelled ARN pattern, so it reaches the service, but names no Chime resource type.
_MALFORMED = "arn:aws:chime:x:y:z"
_BAD_APP_INSTANCE = "An invalid App Instance ARN was supplied for the input parameter."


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


def _public_channels(messaging, app, bearer) -> dict:
    """Channel ARN -> summary for every PUBLIC channel of ``app``."""
    found, token = {}, None
    while True:
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channels(
            AppInstanceArn=app, Privacy="PUBLIC", ChimeBearer=bearer, MaxResults=50, **extra
        )
        for summary in page["Channels"]:
            found[summary["ChannelArn"]] = summary
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChannels refuses an AppInstanceArn that is no AppInstance ARN with a 400
    BadRequestException and its exact message; on the caller's own AppInstance it lists the
    channel just created, and no longer lists it once the channel is deleted.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-listchans-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app),
                             "NotFoundException"))
    caller = identity.create_app_instance_user(
        AppInstanceArn=app,
        AppInstanceUserId=ctx.unique_name("sim2real-caller-"),
        Name="caller",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]

    name = "listed-channel"
    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name=name,
        Mode="UNRESTRICTED",
        Privacy="PUBLIC",
        ChimeBearer=caller,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    # A deleted channel answers a second DeleteChannel with ForbiddenException, so the cleanup
    # deletes it only while the body has not.
    live = {"channel": True}

    def drop_channel() -> None:
        if live["channel"]:
            messaging.delete_channel(ChannelArn=channel, ChimeBearer=caller)

    ctx.on_cleanup(_teardown(drop_channel, "NotFoundException"))

    def until(present: bool) -> dict:
        deadline = time.monotonic() + 30
        listed = _public_channels(messaging, app, caller)
        while (channel in listed) != present and time.monotonic() < deadline:
            time.sleep(2)
            listed = _public_channels(messaging, app, caller)
        assert (channel in listed) == present, (
            f"after {'creating' if present else 'deleting'} the channel, ListChannels on its "
            f"AppInstance returned {len(listed)} channel(s) and the channel listed is "
            f"{channel in listed!r}"
        )
        return listed

    listed = until(True)
    assert set(listed) == {channel}, f"the new AppInstance lists {len(listed)} channels, not 1"
    summary = listed[channel]
    assert (summary["Name"], summary["Mode"], summary["Privacy"]) == (
        name, "UNRESTRICTED", "PUBLIC"
    ), f"the channel is summarised as {summary!r}"

    got = _refusal(lambda: messaging.list_channels(AppInstanceArn=_MALFORMED, ChimeBearer=caller))
    assert got == ("BadRequestException", _BAD_APP_INSTANCE, 400), (
        f"ListChannels on a malformed AppInstanceArn answered {got!r}, expected "
        f"('BadRequestException', {_BAD_APP_INSTANCE!r}, 400)"
    )

    messaging.delete_channel(ChannelArn=channel, ChimeBearer=caller)
    live["channel"] = False
    until(False)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
