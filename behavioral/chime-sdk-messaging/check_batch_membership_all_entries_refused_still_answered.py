"""batch-membership-all-entries-refused-still-answered."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-membership-all-entries-refused-still-answered"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging has no endpoint in us-west-2.
_REGION = "us-east-1"
_BAN_TEXT = "App instance user is banned from Channel."
_BAD_ARN_TEXT = "An invalid app instance user ARN was supplied for the input parameter."


def _delete_quietly_if_gone(op, code="NotFoundException"):
    def cleanup() -> None:
        try:
            op()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return cleanup


def _submit(messaging, channel, caller, arns):
    """Send one batch add; a throttle is waited out a bounded number of times."""
    for pause in (1, 2, 4, 8, None):
        try:
            return messaging.batch_create_channel_membership(
                ChannelArn=channel, ChimeBearer=caller, MemberArns=arns, Type="DEFAULT"
            )
        except ClientError as exc:
            if pause is None or exc.response["Error"]["Code"] != "ThrottledClientException":
                raise
            time.sleep(pause)
    raise AssertionError("the batch add was never sent")


def _listed(messaging, channel, caller):
    seen, token = [], None
    while True:
        page = messaging.list_channel_memberships(
            ChannelArn=channel, ChimeBearer=caller, MaxResults=50,
            **({"NextToken": token} if token else {}),
        )
        seen.extend(row["Member"]["Arn"] for row in page["ChannelMemberships"])
        token = page.get("NextToken")
        if not token:
            return sorted(seen)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch add whose every entry is refused still answers 200: no member is added and
    each refused ARN is in Errors with its reason; an admissible user then joins the same way.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    owner_app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-allrefused-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: identity.delete_app_instance(AppInstanceArn=owner_app)))

    accounts = {}
    for who in ("admin", "barred", "newcomer"):
        user = identity.create_app_instance_user(
            AppInstanceArn=owner_app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{who}-"),
            Name=who,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_delete_quietly_if_gone(
            lambda u=user: identity.delete_app_instance_user(AppInstanceUserArn=u)))
        accounts[who] = user
    admin = accounts["admin"]
    user_prefix = admin.rsplit("/", 1)[0]
    phantoms = [f"{user_prefix}/{ctx.unique_name('sim2real-phantom-')}" for _ in range(2)]

    channel = messaging.create_channel(
        AppInstanceArn=owner_app,
        Name=ctx.unique_name("sim2real-behav-closed-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=admin,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_delete_quietly_if_gone(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=admin)))
    messaging.create_channel_ban(ChannelArn=channel, MemberArn=accounts["barred"],
                                 ChimeBearer=admin)
    before = _listed(messaging, channel, admin)
    assert before == [admin], "a new channel's roster is not exactly its creator"

    nobody = _submit(messaging, channel, admin, [phantoms[0], accounts["barred"], phantoms[1]])
    status = nobody["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 200, f"a batch with every entry refused answered HTTP {status!r}, not 200"
    assert nobody["BatchChannelMemberships"]["Members"] == [], (
        f"a batch with every entry refused still reported "
        f"{len(nobody['BatchChannelMemberships']['Members'])} added member(s)"
    )
    refusals = sorted((e.get("MemberArn"), e.get("ErrorCode"), e.get("ErrorMessage"))
                      for e in nobody["Errors"])
    expected = sorted([(phantoms[0], "Forbidden", _BAD_ARN_TEXT),
                       (accounts["barred"], "Forbidden", _BAN_TEXT),
                       (phantoms[1], "Forbidden", _BAD_ARN_TEXT)])
    assert refusals == expected, (
        f"Errors held {len(refusals)} entries with codes and messages "
        f"{[r[1:] for r in refusals]!r}, expected all three request entries, each with its reason"
    )
    assert _listed(messaging, channel, admin) == before, (
        "the roster changed after a batch add that refused every entry"
    )

    # Control: the identical request shape naming an admissible user is accepted.
    joined = _submit(messaging, channel, admin, [accounts["newcomer"]])
    assert joined["Errors"] == [], f"the admissible batch was refused: {joined['Errors']!r}"
    assert _listed(messaging, channel, admin) == sorted([admin, accounts["newcomer"]]), (
        "the admissible user is missing from the roster after the control batch"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
