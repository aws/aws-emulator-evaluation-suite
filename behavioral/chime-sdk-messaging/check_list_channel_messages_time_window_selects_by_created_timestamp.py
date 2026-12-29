"""list-channel-messages-time-window-selects-by-created-timestamp."""
from __future__ import annotations

import datetime
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-messages-time-window-selects-by-created-timestamp"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# The messaging API is offered only in us-east-1 and eu-central-1, and a channel is reachable only
# through the Region of the AppInstance holding it, so the Region belongs to the service.
_REGION = "us-east-1"
_BODIES = ("alpha", "bravo", "charlie", "delta")
# Sends spaced beyond one second get distinct CreatedTimestamps even at second precision.
_GAP_S = 1.5


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and re-raises every error except the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _walk(messaging, channel, bearer, **window):
    """Every message the window selects, oldest first, two per page until no NextToken remains."""
    found, token = [], None
    for _ in range(len(_BODIES) + 2):
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_messages(
            ChannelArn=channel, ChimeBearer=bearer, SortOrder="ASCENDING", MaxResults=2,
            **window, **extra,
        )
        found.extend(page["ChannelMessages"])
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError(f"a channel of {len(_BODIES)} messages still issued a NextToken")


def _until(read, ok, what, budget_s):
    """Re-read until ``ok`` accepts the value; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """NotBefore and NotAfter select a channel's messages by CreatedTimestamp, inclusive at both ends,
    and the selection keeps ascending creation order across pages; a window ending before the first
    message selects none."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 60.0))

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-window-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                         "NotFoundException"))

    author = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-author-"),
        Name="author",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance_user(AppInstanceUserArn=author),
                         "NotFoundException"))

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-window-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=author,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_undo(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=author),
                         "NotFoundException"))
    assert channel.startswith(f"{instance}/channel/"), (
        f"CreateChannel returned an ARN outside its AppInstance: {channel!r}"
    )

    sent = []
    for n, body in enumerate(_BODIES):
        if n:
            time.sleep(_GAP_S)
        sent.append(messaging.send_channel_message(
            ChannelArn=channel, Content=body, Type="STANDARD", Persistence="PERSISTENT",
            ChimeBearer=author, ClientRequestToken=uuid.uuid4().hex,
        )["MessageId"])
    assert len(set(sent)) == len(_BODIES), f"the sends minted {len(set(sent))} distinct ids"

    every = _until(lambda: _walk(messaging, channel, author),
                   lambda ms: {m["MessageId"] for m in ms} == set(sent),
                   "the unbounded listing never showed exactly the four sent messages", budget)
    stamps = {m["MessageId"]: m["CreatedTimestamp"] for m in every}
    ordered = [m["MessageId"] for m in every]
    assert ordered == sent, f"ASCENDING listed {ordered!r}, expected send order {sent!r}"
    in_order = [stamps[i] for i in sent]
    assert all(a < b for a, b in zip(in_order, in_order[1:])), (
        f"CreatedTimestamp does not strictly grow with send order: {in_order!r}"
    )

    pivot, upper = stamps[sent[1]], stamps[sent[2]]
    windows = (
        ("NotBefore at the second message's timestamp", {"NotBefore": pivot}, sent[1:]),
        ("NotAfter at the third message's timestamp", {"NotAfter": upper}, sent[:3]),
        ("the window closed on the second and third timestamps",
         {"NotBefore": pivot, "NotAfter": upper}, sent[1:3]),
    )
    for what, window, expected in windows:
        listed = _until(lambda w=window: _walk(messaging, channel, author, **w),
                        lambda ms, e=expected: [m["MessageId"] for m in ms] == e,
                        f"{what} never listed messages {expected!r}", budget)
        bodies = [_BODIES[sent.index(i)] for i in expected]
        assert [m["Content"] for m in listed] == bodies, (
            f"{what} carried contents {[m.get('Content') for m in listed]!r}, expected {bodies!r}"
        )

    before_all = stamps[sent[0]] - datetime.timedelta(minutes=10)
    none = _walk(messaging, channel, author, NotAfter=before_all)
    assert none == [], f"a window ending before the first message listed {len(none)} message(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
