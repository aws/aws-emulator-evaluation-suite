"""memberships-for-user-malformed-user-arn-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "memberships-for-user-malformed-user-arn-rejected"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served from us-east-1 and eu-central-1 only.
_REGION = "us-east-1"
# Matches the modelled ARN pattern, so it reaches the service, but names no Chime resource type.
_MALFORMED = "arn:aws:chime:x:y:z"
_BAD_ARN = "An invalid ARN was supplied for the input parameter."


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


def _joined(messaging, user) -> dict:
    """Channel ARN -> summary for every channel ``user`` belongs to, read as that user."""
    found, token = {}, None
    while True:
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships_for_app_instance_user(
            AppInstanceUserArn=user, ChimeBearer=user, MaxResults=50, **extra
        )
        for row in page["ChannelMemberships"]:
            found[row["ChannelSummary"]["ChannelArn"]] = row
        token = page.get("NextToken")
        if not token:
            return found


def _await(read, want, what):
    deadline = time.monotonic() + 30
    got = read()
    while got != want and time.monotonic() < deadline:
        time.sleep(2)
        got = read()
    assert got == want, (
        f"{what}: {len(got)} channel(s) listed, {len(got & want)} of the {len(want)} expected"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChannelMembershipsForAppInstanceUser refuses an AppInstanceUserArn that is no Chime ARN
    with a 400 BadRequestException and its exact message; for the user's own ARN it lists the
    channel the user joined, as DEFAULT, and drops it once the membership is deleted.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-userchans-"),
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
    channel_name = "user-memberships"
    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name=channel_name,
        Mode="RESTRICTED",
        Privacy="PUBLIC",
        ChimeBearer=host,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=host),
                             "NotFoundException"))

    _await(lambda: set(_joined(messaging, member)), set(),
           "channels listed for a user who joined none")

    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=member, Type="DEFAULT", ChimeBearer=host
    )
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel_membership(ChannelArn=channel, MemberArn=member,
                                                    ChimeBearer=host),
        "NotFoundException"))

    _await(lambda: set(_joined(messaging, member)), {channel},
           "channels listed for the user after joining one")
    row = _joined(messaging, member)[channel]
    summary = (row["ChannelSummary"]["Name"], row["ChannelSummary"]["Mode"],
               row["ChannelSummary"]["Privacy"], row["AppInstanceUserMembershipSummary"]["Type"])
    assert summary == (channel_name, "RESTRICTED", "PUBLIC", "DEFAULT"), (
        f"the joined channel was summarised as {summary!r}"
    )

    got = _refusal(lambda: messaging.list_channel_memberships_for_app_instance_user(
        AppInstanceUserArn=_MALFORMED, ChimeBearer=member))
    assert got == ("BadRequestException", _BAD_ARN, 400), (
        f"a malformed AppInstanceUserArn answered {got!r}, expected "
        f"('BadRequestException', {_BAD_ARN!r}, 400)"
    )

    messaging.delete_channel_membership(ChannelArn=channel, MemberArn=member, ChimeBearer=host)
    _await(lambda: set(_joined(messaging, member)), set(),
           "channels listed for the user after the membership was deleted")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
