"""batch-membership-unknown-user-reported-in-errors."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-membership-unknown-user-reported-in-errors"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served from us-east-1 and eu-central-1 only; the channel lives where its
# AppInstance does.
_REGION = "us-east-1"
_UNKNOWN_USER = "An invalid app instance user ARN was supplied for the input parameter."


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


def _member_arns(messaging, channel, bearer) -> set:
    arns, token = set(), None
    while True:
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships(ChannelArn=channel, ChimeBearer=bearer, **extra)
        arns.update(m["Member"]["Arn"] for m in page["ChannelMemberships"])
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch add naming one real user and one user the AppInstance never created adds the real
    one and reports the other in Errors[] with code Forbidden and its exact message; the
    channel's member list then holds the creator and the real user, never the unknown ARN.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-batchmem-"),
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

    creator = new_user("creator")
    joiner = new_user("joiner")
    unknown = f"{app}/user/{ctx.unique_name('sim2real-never-made-')}"

    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name="batch-membership",
        Mode="RESTRICTED",
        Privacy="PUBLIC",
        ChimeBearer=creator,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=creator),
                             "NotFoundException"))

    answer = messaging.batch_create_channel_membership(
        ChannelArn=channel, MemberArns=[joiner, unknown], ChimeBearer=creator
    )
    added = [m["Arn"] for m in answer["BatchChannelMemberships"]["Members"]]
    assert added == [joiner], f"the batch reported members {added!r}, expected only the real user"
    errors = [(e["MemberArn"], e["ErrorCode"], e["ErrorMessage"]) for e in answer["Errors"]]
    assert errors == [(unknown, "Forbidden", _UNKNOWN_USER)], (
        f"Errors[] was {errors!r}, expected one entry for the unknown user with code "
        f"'Forbidden' and message {_UNKNOWN_USER!r}"
    )
    inviter = answer["BatchChannelMemberships"]["InvitedBy"]["Arn"]
    assert inviter == creator, "InvitedBy does not name the bearer that sent the batch"

    want = {creator, joiner}
    deadline = time.monotonic() + 30
    members = _member_arns(messaging, channel, creator)
    while members != want and time.monotonic() < deadline:
        time.sleep(2)
        members = _member_arns(messaging, channel, creator)
    assert members == want, (
        f"the channel lists {len(members)} member(s); expected the creator and the real user, "
        f"unknown ARN listed: {unknown in members!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
