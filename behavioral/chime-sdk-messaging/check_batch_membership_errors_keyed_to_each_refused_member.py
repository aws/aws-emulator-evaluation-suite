"""batch-membership-errors-keyed-to-each-refused-member."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-membership-errors-keyed-to-each-refused-member"
GROUP = "membership"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in us-west-2; the AppInstance lives in a Region that is.
_REGION = "us-east-1"
_BANNED = "App instance user is banned from Channel."
_NO_SUCH_USER = "An invalid app instance user ARN was supplied for the input parameter."


def _undo(fn, *not_found):
    """A cleanup calling ``fn``; any failure but the resource's own not-found code raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _join(messaging, channel, moderator, member_arns):
    """One batch membership request, retried with backoff only while throttled."""
    waits = [1, 2, 4, 8]
    while True:
        try:
            return messaging.batch_create_channel_membership(
                ChannelArn=channel, MemberArns=member_arns, Type="DEFAULT",
                ChimeBearer=moderator,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ThrottledClientException" or not waits:
                raise
        time.sleep(waits.pop(0))


def _by_member(errors):
    """Errors keyed by MemberArn; a member reported twice fails."""
    keyed = {}
    for entry in errors:
        arn = entry.get("MemberArn")
        assert arn not in keyed, f"Errors reports one member ARN twice: {errors!r}"
        keyed[arn] = (entry.get("ErrorCode"), entry.get("ErrorMessage"))
    return keyed


def _member_arns(messaging, channel, moderator):
    found, token = set(), None
    while True:
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships(
            ChannelArn=channel, ChimeBearer=moderator, MaxResults=50, **kwargs
        )
        found.update(item["Member"]["Arn"] for item in page["ChannelMemberships"])
        token = page.get("NextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Each refused entry of a batch add is reported against its own MemberArn with its own
    reason (banned, unknown user), whatever its position; once the ban is lifted the same
    user is accepted.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-batcherr-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance(AppInstanceArn=app),
                         "NotFoundException"))

    def new_user(label):
        arn = identity.create_app_instance_user(
            AppInstanceArn=app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_undo(
            lambda: identity.delete_app_instance_user(AppInstanceUserArn=arn),
            "NotFoundException"))
        return arn

    moderator = new_user("moderator")
    outcast = new_user("outcast")
    guest = new_user("guest")
    stranger = guest.rsplit("/", 1)[0] + "/" + ctx.unique_name("sim2real-absent-")

    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name=ctx.unique_name("sim2real-behav-lobby-"),
        Mode="UNRESTRICTED",
        Privacy="PUBLIC",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
    )["ChannelArn"]
    ctx.on_cleanup(_undo(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))
    messaging.create_channel_ban(ChannelArn=channel, MemberArn=outcast, ChimeBearer=moderator)

    # The refused entries sit first and last, with the accepted one between them.
    mixed = _join(messaging, channel, moderator, [outcast, guest, stranger])
    reasons = _by_member(mixed["Errors"])
    assert reasons == {
        outcast: ("Forbidden", _BANNED),
        stranger: ("Forbidden", _NO_SUCH_USER),
    }, (
        f"Errors mapped member ARNs to {sorted(reasons.values())!r}, expected the banned user "
        f"with {_BANNED!r} and the unknown user with {_NO_SUCH_USER!r}"
    )
    accepted = [m["Arn"] for m in mixed["BatchChannelMemberships"]["Members"]]
    assert accepted == [guest], (
        f"the batch added {len(accepted)} member(s), expected only the one admissible user"
    )
    assert _member_arns(messaging, channel, moderator) == {moderator, guest}, (
        "the roster after the mixed batch is not exactly the moderator and the accepted guest"
    )

    messaging.delete_channel_ban(ChannelArn=channel, MemberArn=outcast, ChimeBearer=moderator)
    retry = _join(messaging, channel, moderator, [outcast])
    assert retry["Errors"] == [], (
        f"after the ban was lifted the batch still refused entries: "
        f"{[(e.get('ErrorCode'), e.get('ErrorMessage')) for e in retry['Errors']]!r}"
    )
    assert [m["Arn"] for m in retry["BatchChannelMemberships"]["Members"]] == [outcast], (
        "after the ban was lifted the batch did not report the formerly banned user as added"
    )
    assert _member_arns(messaging, channel, moderator) == {moderator, guest, outcast}, (
        "the roster after lifting the ban lacks the formerly banned user or holds extras"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
