"""list-channel-messages-unissued-next-token-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-messages-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served only from us-east-1 and eu-central-1, and a channel is addressable only
# through the Region of the AppInstance that holds it.
_REGION = "us-east-1"
_DECRYPT = "Pagination token exception in operation 'ListChannelMessages': decryption error"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ListChannelMessages refuses a NextToken it never issued with ValidationException, while the
    token it did issue resumes the listing on the next message and the channel's messages are intact.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-msgtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    author = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-author-"),
        Name="author",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=author),
                             "NotFoundException"))

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-msgtok-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=author,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=author),
                             "NotFoundException"))

    sent = []
    for word in ("alpha", "bravo", "charlie"):
        sent.append(messaging.send_channel_message(
            ChannelArn=channel,
            Content=f"page-probe-{word}",
            Type="STANDARD",
            Persistence="PERSISTENT",
            ChimeBearer=author,
            ClientRequestToken=uuid.uuid4().hex,
        )["MessageId"])

    first = messaging.list_channel_messages(
        ChannelArn=channel, ChimeBearer=author, SortOrder="ASCENDING", MaxResults=1
    )
    first_ids = [m["MessageId"] for m in first["ChannelMessages"]]
    assert first_ids == sent[:1], f"the first ascending page held {first_ids!r}, not {sent[:1]!r}"
    issued = first.get("NextToken")
    assert issued, "a one-entry page over three messages issued no NextToken"

    # The issued token with its tail overwritten: same length and alphabet, never issued.
    tail = "B" * 8 if issued.endswith("A" * 8) else "A" * 8
    got = _refusal(lambda: messaging.list_channel_messages(
        ChannelArn=channel, ChimeBearer=author, SortOrder="ASCENDING", MaxResults=1,
        NextToken=issued[:-8] + tail,
    ))
    assert got == ("ValidationException", _DECRYPT), (
        f"an altered NextToken was answered {got!r}, expected ValidationException {_DECRYPT!r}"
    )

    resumed = messaging.list_channel_messages(
        ChannelArn=channel, ChimeBearer=author, SortOrder="ASCENDING", MaxResults=1,
        NextToken=issued,
    )
    resumed_ids = [m["MessageId"] for m in resumed["ChannelMessages"]]
    assert resumed_ids == sent[1:2], (
        f"the issued NextToken resumed on {resumed_ids!r}, expected the second message {sent[1:2]!r}"
    )

    whole = messaging.list_channel_messages(
        ChannelArn=channel, ChimeBearer=author, SortOrder="ASCENDING", MaxResults=50
    )
    contents = [m["Content"] for m in whole["ChannelMessages"]]
    assert contents == ["page-probe-alpha", "page-probe-bravo", "page-probe-charlie"], (
        f"after the refused page the channel holds {contents!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
