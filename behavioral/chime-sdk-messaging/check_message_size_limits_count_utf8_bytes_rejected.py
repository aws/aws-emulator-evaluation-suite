"""message-size-limits-count-utf8-bytes-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-size-limits-count-utf8-bytes-rejected"
GROUP = "data-plane"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1 and a channel lives in its AppInstance's region,
# so the region is pinned by the service, not chosen by the run.
_REGION = "us-east-1"

_CONTROL_LIMIT = 30      # bytes, CONTROL messages
_STANDARD_LIMIT = 4096   # bytes, STANDARD messages
_WIDE = "€"         # EURO SIGN: one character, three UTF-8 bytes


def _refusal(fn, **kwargs):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn(**kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _history(messaging, channel, bearer):
    """Every message id the channel's persisted history holds, across pages."""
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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """CONTROL (30) and STANDARD (4096) content limits count UTF-8 bytes, not characters: a body of
    multi-byte characters under the character count but over the byte count is refused with
    BadRequestException, and only accepted messages reach the channel history.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/APIReference/API_messaging-chime_SendChannelMessage.html
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-behav-size-"), ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(lambda: identity.delete_app_instance(AppInstanceArn=app))
    sender = identity.create_app_instance_user(
        AppInstanceArn=app, AppInstanceUserId=ctx.unique_name("sim2real-behav-writer-"),
        Name="writer", ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    channel = messaging.create_channel(
        AppInstanceArn=app, Name=ctx.unique_name("sim2real-behav-sizes-"), Mode="RESTRICTED",
        Privacy="PRIVATE", ClientRequestToken=uuid.uuid4().hex, ChimeBearer=sender,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=sender))

    def send(content, kind, **extra):
        return messaging.send_channel_message(
            ChannelArn=channel, Content=content, Type=kind, Persistence="PERSISTENT",
            ChimeBearer=sender, ClientRequestToken=uuid.uuid4().hex, **extra,
        )

    control_fit = _WIDE * (_CONTROL_LIMIT // len(_WIDE.encode()))
    control_over = control_fit + _WIDE
    standard_fit = "s" * _STANDARD_LIMIT
    standard_over = _WIDE * (_STANDARD_LIMIT // len(_WIDE.encode()) + 1)
    assert len(control_over) < _CONTROL_LIMIT < len(control_over.encode()), (
        f"the CONTROL probe must be under the limit in characters and over it in bytes: "
        f"{len(control_over)} chars, {len(control_over.encode())} bytes"
    )
    assert len(standard_over) < _STANDARD_LIMIT < len(standard_over.encode()), (
        f"the STANDARD probe must be under the limit in characters and over it in bytes: "
        f"{len(standard_over)} chars, {len(standard_over.encode())} bytes"
    )

    # Positive controls: each body exactly at its byte limit is accepted.
    accepted = []
    for label, content, kind in (("control at limit", control_fit, "CONTROL"),
                                 ("standard at limit", standard_fit, "STANDARD")):
        sent = send(content, kind)
        assert sent["Status"]["Value"] == "SENT", (
            f"{label} ({len(content.encode())} bytes) reported {sent['Status']!r}, expected SENT"
        )
        accepted.append(sent["MessageId"])

    got = _refusal(send, content=control_over, kind="CONTROL")
    assert got == ("BadRequestException", "Control Messages size limit exceeded."), (
        f"a CONTROL body one wide character over the byte limit got {got!r}"
    )
    got = _refusal(send, content=standard_over, kind="STANDARD")
    assert got == ("BadRequestException", "Channel Messages size limit exceeded."), (
        f"a STANDARD body over the byte limit got {got!r}"
    )

    history = _history(messaging, channel, sender)
    assert sorted(history) == sorted(accepted), (
        f"the channel history should hold exactly the {len(accepted)} accepted messages; "
        f"it holds {len(history)}, of which {len(set(history) & set(accepted))} were accepted"
    )
    for message_id, content in zip(accepted, (control_fit, standard_fit)):
        stored = messaging.get_channel_message(
            ChannelArn=channel, MessageId=message_id, ChimeBearer=sender,
        )["ChannelMessage"]
        assert stored["Content"] == content, (
            f"an accepted body read back as {len(stored['Content'].encode())} bytes, "
            f"expected {len(content.encode())} bytes unchanged"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
