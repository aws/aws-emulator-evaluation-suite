"""list-channel-bans-unissued-next-token-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-bans-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1; the channel lives in its AppInstance's Region.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _banned(messaging, channel, bearer, token=None):
    """One ListChannelBans page of size one: (member arns, next token)."""
    page = messaging.list_channel_bans(
        ChannelArn=channel, ChimeBearer=bearer, MaxResults=1,
        **({"NextToken": token} if token is not None else {}),
    )
    return [b["Member"]["Arn"] for b in page["ChannelBans"]], page.get("NextToken")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChannelBans follows the NextToken it issued to the last page, yet refuses a token it
    never issued as tampered, and the ban list read afterwards is unchanged.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-bans-ai-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app_instance),
                             "NotFoundException"))

    users = []
    for role in ("moderator", "first", "second"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=app_instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-bans-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        users.append(arn)
    moderator, first, second = users

    channel = messaging.create_channel(
        AppInstanceArn=app_instance,
        Name=ctx.unique_name("sim2real-bans-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))

    for member in (first, second):
        messaging.create_channel_ban(ChannelArn=channel, MemberArn=member, ChimeBearer=moderator)

    page1, token = _banned(messaging, channel, moderator)
    assert len(page1) == 1, f"a MaxResults=1 page held {len(page1)} bans, expected 1"
    assert token, f"two bans and a page of one returned no NextToken: {token!r}"
    page2, last = _banned(messaging, channel, moderator, token)
    assert len(page2) == 1, f"the page after the issued token held {len(page2)} bans, expected 1"
    assert last is None, f"the last page of two bans still carried a NextToken: {last!r}"
    assert sorted(page1 + page2) == sorted([first, second]), (
        f"the two pages listed {len(set(page1 + page2))} distinct banned members, "
        f"expected exactly the two the check banned"
    )

    forged = "unissued-" + "0" * 32
    got = _refusal(lambda: _banned(messaging, channel, moderator, forged))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListChannelBans': "
        "decoding error; possible tampering detected",
    ), (
        f"an unissued NextToken drew {got!r}"
    )

    again, token_again = _banned(messaging, channel, moderator)
    rest, _ = _banned(messaging, channel, moderator, token_again)
    assert sorted(again + rest) == sorted([first, second]), (
        f"after the refused page the bans list held {len(set(again + rest))} distinct members, "
        f"expected the same two"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
