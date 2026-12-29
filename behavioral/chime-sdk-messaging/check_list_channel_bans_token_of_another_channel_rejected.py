"""list-channel-bans-token-of-another-channel-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-bans-token-of-another-channel-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned; its AppInstances and channels live in us-east-1.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _ban_page(messaging, channel, bearer, token=None):
    """One single-entry ListChannelBans page: (banned member ARNs, NextToken or None)."""
    extra = {"NextToken": token} if token is not None else {}
    page = messaging.list_channel_bans(
        ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **extra)
    return [b["Member"]["Arn"] for b in page["ChannelBans"]], page.get("NextToken")


def _ban_walk(messaging, channel, bearer, ctx):
    """Every banned member of ``channel`` across single-entry pages, in page order."""
    seen, token = [], None
    while True:
        arns, token = _ban_page(messaging, channel, bearer, token)
        seen.extend(arns)
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError(f"ListChannelBans still issued tokens after {len(seen)} bans")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NextToken ListChannelBans issued while paging one channel is refused with
    ValidationException when presented for a second channel, and still resumes its own channel.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-bantok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:chime:{re.escape(_REGION)}:{ctx.account}:app-instance/[-0-9a-f]+",
        instance), f"CreateAppInstance answered an ARN of unexpected shape: {instance!r}"

    people = {}
    for label in ("owner", "alpha", "bravo", "charlie", "delta"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-bantok-{label}-"),
            Name=f"person-{label}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/user/"), f"user ARN outside its AppInstance: {arn!r}"
        people[label] = arn
    owner = people["owner"]

    rooms = {}
    for room in ("east", "west"):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=f"room-{room}",
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=owner),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/channel/"), f"channel ARN outside its AppInstance: {arn!r}"
        rooms[room] = arn

    banned = {"east": {people["alpha"], people["bravo"]},
              "west": {people["charlie"], people["delta"]}}
    for room, members in banned.items():
        for member in sorted(members):
            messaging.create_channel_ban(
                ChannelArn=rooms[room], MemberArn=member, ChimeBearer=owner)

    # A new ban may reach the listing a moment after CreateChannelBan answers.
    deadline = time.monotonic() + 60
    while True:
        walks = {r: _ban_walk(messaging, rooms[r], owner, ctx) for r in rooms}
        if all(set(walks[r]) == banned[r] for r in rooms) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for room in rooms:
        assert sorted(walks[room]) == sorted(banned[room]), (
            f"room {room!r} listed {len(walks[room])} bans ({len(set(walks[room]))} distinct), "
            f"expected exactly the {len(banned[room])} placed in it"
        )

    first, token = _ban_page(messaging, rooms["east"], owner)
    assert len(first) == 1 and isinstance(token, str) and token, (
        f"a one-entry page of two bans held {len(first)} entries and NextToken {bool(token)!r}"
    )

    got = _refused(lambda: _ban_page(messaging, rooms["west"], owner, token))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListChannelBans': "
        "filter parameters changed in the request",
    ), f"the east room's token presented for the west room drew {got!r}"

    rest, last = _ban_page(messaging, rooms["east"], owner, token)
    assert last is None and set(first + rest) == banned["east"], (
        f"the token on its own room then listed {len(rest)} more bans and NextToken "
        f"{bool(last)!r}; expected the remaining east ban and no token"
    )
    assert set(_ban_walk(messaging, rooms["west"], owner, ctx)) == banned["west"], (
        "the west room's bans changed after the refused page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
