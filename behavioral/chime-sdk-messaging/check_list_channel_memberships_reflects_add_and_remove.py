"""list-channel-memberships-reflects-add-and-remove."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-memberships-reflects-add-and-remove"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in every Region; an AppInstance and its channels live in
# us-east-1, one of the Regions that offers it.
_REGION = "us-east-1"
# A user that is no longer a member is refused, not told the membership is missing.
_GONE = "You do not have sufficient access to perform this action."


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


def _listed(messaging, channel, bearer, **kw):
    arns, token = set(), None
    for _ in range(20):
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=50, **kw, **extra
        )
        arns |= {m["Member"]["Arn"] for m in page["ChannelMemberships"]}
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError("ListChannelMemberships never stopped paging")


def _until(read, want, what, budget_s=60.0):
    """Poll ``read()`` until it equals ``want``; raise naming the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read had {len(got)} entries, wanted {len(want)}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A member added to a channel is listed by ListChannelMemberships and described as DEFAULT;
    once its membership is deleted the roster drops it and describing it is Forbidden.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-raw-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=app), "NotFoundException"
    ))
    arns = []
    for who in ("admin", "stayer", "leaver"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-raw-{who}-"),
            Name=who,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException",
        ))
        arns.append(arn)
    admin, stayer, leaver = arns

    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name=ctx.unique_name("sim2real-raw-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=admin,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=admin),
        "NotFoundException",
    ))

    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=stayer, Type="DEFAULT", ChimeBearer=admin
    )
    # The channel's creator is a member of it from the start.
    _until(lambda: _listed(messaging, channel, admin), {admin, stayer},
           "the first member never appeared in the roster beside the creator")

    added = messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=leaver, Type="DEFAULT", ChimeBearer=admin
    )
    assert added["Member"]["Arn"] == leaver, "CreateChannelMembership echoed a different member"
    _until(lambda: _listed(messaging, channel, admin), {admin, stayer, leaver},
           "the roster never listed the member added second beside the first")
    described = messaging.describe_channel_membership(
        ChannelArn=channel, MemberArn=leaver, ChimeBearer=admin
    )["ChannelMembership"]
    assert described["Member"]["Arn"] == leaver and described["Type"] == "DEFAULT", (
        f"DescribeChannelMembership answered type {described.get('Type')!r} for another member"
        if described["Member"]["Arn"] != leaver
        else f"DescribeChannelMembership reported type {described.get('Type')!r}, expected DEFAULT"
    )

    messaging.delete_channel_membership(ChannelArn=channel, MemberArn=leaver, ChimeBearer=admin)
    _until(lambda: _listed(messaging, channel, admin), {admin, stayer},
           "the roster never dropped the deleted member while keeping the other")
    try:
        messaging.describe_channel_membership(
            ChannelArn=channel, MemberArn=leaver, ChimeBearer=admin
        )
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("DescribeChannelMembership still answered for the deleted member")
    assert got == ("ForbiddenException", _GONE), (
        f"describing the deleted membership got {got!r}, "
        f"expected ('ForbiddenException', {_GONE!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
