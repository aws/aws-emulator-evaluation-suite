"""deleted-message-read-back-forbidden-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-message-read-back-forbidden-rejected"
GROUP = "data-plane"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1 and a channel lives in its AppInstance's region,
# so the region is pinned by the service, not chosen by the run.
_REGION = "us-east-1"

_DENIED = ("ForbiddenException", "You do not have sufficient access to perform this action.")


def _refusal(fn, **kwargs):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _history(messaging, channel, bearer):
    """Every message id in the channel's persisted history, across pages."""
    ids, token = [], None
    while True:
        page = messaging.list_channel_messages(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=50,
            **({"NextToken": token} if token else {}),
        )
        ids.extend(m["MessageId"] for m in page["ChannelMessages"])
        token = page.get("NextToken")
        if not token:
            return ids


def _delete_as_admin(messaging, channel, message_id, admin, attempts=8):
    """DeleteChannelMessage by a freshly granted AppInstanceAdmin, retried while the grant lands."""
    for attempt in range(attempts):
        try:
            return messaging.delete_channel_message(
                ChannelArn=channel, MessageId=message_id, ChimeBearer=admin,
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ForbiddenException" or attempt == attempts - 1:
                raise
        time.sleep(min(2 ** attempt, 8))


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once an AppInstanceAdmin deletes a message, GetChannelMessage and GetChannelMessageStatus on
    its id answer ForbiddenException to sender and admin alike, its sender's edit of it is refused
    while an edit of the surviving message lands, and the history drops only the deleted id.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_messaging-chime_DeleteChannelMessage.html
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-erase-"), ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(lambda: identity.delete_app_instance(AppInstanceArn=app))
    admin, author = (
        identity.create_app_instance_user(
            AppInstanceArn=app, AppInstanceUserId=ctx.unique_name(f"sim2real-behav-{role}-"),
            Name=role, ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        for role in ("admin", "author")
    )
    identity.create_app_instance_admin(AppInstanceAdminArn=admin, AppInstanceArn=app)
    ctx.on_cleanup(lambda: identity.delete_app_instance_admin(
        AppInstanceAdminArn=admin, AppInstanceArn=app))
    channel = messaging.create_channel(
        AppInstanceArn=app, Name=ctx.unique_name("sim2real-behav-erase-ch-"), Mode="RESTRICTED",
        Privacy="PRIVATE", ClientRequestToken=uuid.uuid4().hex, ChimeBearer=admin,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=admin))
    messaging.batch_create_channel_membership(
        ChannelArn=channel, MemberArns=[author], ChimeBearer=admin,
    )

    def send(body):
        return messaging.send_channel_message(
            ChannelArn=channel, Content=body, Type="STANDARD", Persistence="PERSISTENT",
            ChimeBearer=author, ClientRequestToken=uuid.uuid4().hex,
        )["MessageId"]

    doomed, kept = send("sim2real-to-be-deleted"), send("sim2real-to-be-kept")
    before = messaging.get_channel_message(
        ChannelArn=channel, MessageId=doomed, ChimeBearer=author,
    )["ChannelMessage"]
    assert before["Content"] == "sim2real-to-be-deleted", (
        f"the message read back before deletion as {before['Content']!r}"
    )

    _delete_as_admin(messaging, channel, doomed, admin)

    for who, bearer in (("author", author), ("admin", admin)):
        for op, fn in (("GetChannelMessage", messaging.get_channel_message),
                       ("GetChannelMessageStatus", messaging.get_channel_message_status)):
            got = _refusal(fn, ChannelArn=channel, MessageId=doomed, ChimeBearer=bearer)
            assert got == _DENIED, (
                f"{op} of a deleted message by the {who} got {got!r}, expected {_DENIED!r}"
            )

    def edit(message_id):
        return messaging.update_channel_message(
            ChannelArn=channel, MessageId=message_id, Content="sim2real-edited",
            ChimeBearer=author,
        )

    got = _refusal(edit, message_id=doomed)
    assert got == _DENIED, (
        f"UpdateChannelMessage of a deleted message by its sender got {got!r}, expected {_DENIED!r}"
    )
    edited = edit(kept)
    assert edited["MessageId"] == kept, (
        f"UpdateChannelMessage of the surviving message answered for {edited.get('MessageId')!r}"
    )

    history = _history(messaging, channel, author)
    assert history == [kept], (
        f"the history should hold only the surviving message; it holds {len(history)} ids, "
        f"deleted one present: {doomed in history}, survivor present: {kept in history}"
    )
    survivor = messaging.get_channel_message(
        ChannelArn=channel, MessageId=kept, ChimeBearer=author,
    )["ChannelMessage"]
    assert survivor["Content"] == "sim2real-edited", (
        f"the surviving message read back as {survivor['Content']!r}, expected its edited content"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
