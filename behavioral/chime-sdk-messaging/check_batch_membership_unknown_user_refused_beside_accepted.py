"""batch-membership-unknown-user-refused-beside-accepted."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-membership-unknown-user-refused-beside-accepted"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging has no us-west-2 endpoint; an AppInstance and its channels live in one
# of the Regions that serve it.
_REGION = "us-east-1"
_INVALID_USER = "An invalid app instance user ARN was supplied for the input parameter."


def _teardown(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _batch_add(messaging, channel, bearer, arns):
    """BatchCreateChannelMembership, backing off while the per-second batch rate limit holds."""

    def send():
        return messaging.batch_create_channel_membership(
            ChannelArn=channel, Type="DEFAULT", MemberArns=arns, ChimeBearer=bearer
        )

    for delay in (1, 2, 4, 8):
        try:
            return send()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottledClientException":
                raise
        time.sleep(delay)
    return send()


def _roster(messaging, channel, bearer):
    arns, token = [], None
    while True:
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=50, **extra
        )
        arns += [m["Member"]["Arn"] for m in page["ChannelMemberships"]]
        token = page.get("NextToken")
        if not token:
            return arns


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch add naming one user the AppInstance does not have still adds the real users
    beside it, and lists only the unknown ARN in Errors as Forbidden with its exact message.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_messaging-chime_BatchCreateChannelMembership.html
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-batchjoin-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    people = {}
    for role in ("host", "alice", "bob"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        people[role] = arn
    host = people["host"]
    # Same ARN shape as a real user of this AppInstance, under an id it never created.
    unknown = people["alice"].rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-nobody-")

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-behav-room-"),
        Mode="UNRESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=host,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=host),
        "NotFoundException"))

    answer = _batch_add(messaging, channel, host, [people["alice"], unknown, people["bob"]])
    added = sorted(m["Arn"] for m in answer["BatchChannelMemberships"]["Members"])
    assert added == sorted([people["alice"], people["bob"]]), (
        f"the batch reported {len(added)} added member(s) {added!r}, expected exactly the two "
        f"real users"
    )
    refused = [(e.get("MemberArn"), e.get("ErrorCode"), e.get("ErrorMessage"))
               for e in answer["Errors"]]
    assert refused == [(unknown, "Forbidden", _INVALID_USER)], (
        f"Errors was {refused!r}, expected one Forbidden entry for the unknown user ARN with "
        f"the message {_INVALID_USER!r}"
    )
    assert answer["BatchChannelMemberships"]["ChannelArn"] == channel, (
        "the batch answer names a different channel than the one the request targeted"
    )

    roster = _roster(messaging, channel, host)
    assert unknown not in roster, "the refused unknown user ARN appears in the channel roster"
    assert sorted(roster) == sorted([host, people["alice"], people["bob"]]), (
        f"the roster holds {len(roster)} member(s), expected the channel creator and the two "
        f"accepted users"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
