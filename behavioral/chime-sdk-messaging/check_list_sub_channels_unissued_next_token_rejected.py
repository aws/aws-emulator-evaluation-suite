"""list-sub-channels-unissued-next-token-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sub-channels-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Elastic channels are offered only in us-east-1.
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


def _sub_page(messaging, channel, bearer, token=None):
    """One ListSubChannels page of size one: (summaries, next token)."""
    page = messaging.list_sub_channels(
        ChannelArn=channel, ChimeBearer=bearer, MaxResults=1,
        **({"NextToken": token} if token is not None else {}),
    )
    return page["SubChannels"], page.get("NextToken")


def _all_subs(messaging, channel, bearer):
    """Every sub-channel summary, following the issued tokens."""
    out, token = [], None
    for _ in range(20):
        subs, token = _sub_page(messaging, channel, bearer, token)
        out.extend(subs)
        if not token:
            return out
    raise AssertionError("ListSubChannels was still issuing tokens after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An elastic channel that scales out to two sub-channels pages them one at a time through
    the NextToken ListSubChannels issued, and refuses a token it never issued as tampered.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-elastic-ai-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app_instance),
                             "NotFoundException"))

    users = []
    for role in ("moderator", "m1", "m2", "m3"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=app_instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-elastic-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        users.append(arn)
    moderator, members = users[0], users[1:]

    channel = messaging.create_channel(
        AppInstanceArn=app_instance,
        Name=ctx.unique_name("sim2real-elastic-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
        ElasticChannelConfiguration={
            "MaximumSubChannels": 2,
            "TargetMembershipsPerSubChannel": 2,
            "MinimumMembershipPercentage": 1,
        },
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))

    # Two members fill one sub-channel at its target of two; the third forces a scale-out.
    for member in members:
        messaging.create_channel_membership(
            ChannelArn=channel, MemberArn=member, Type="DEFAULT", ChimeBearer=moderator)

    deadline = time.monotonic() + 120
    while True:
        subs = _all_subs(messaging, channel, moderator)
        if len(subs) == 2 and sum(s["MembershipCount"] for s in subs) == 3:
            break
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    counts = sorted(s["MembershipCount"] for s in subs)
    assert len(subs) == 2 and sum(counts) == 3, (
        f"three members at a target of two settled into sub-channels holding {counts!r}, "
        f"expected two sub-channels holding three members"
    )
    ids = [s["SubChannelId"] for s in subs]
    assert len(set(ids)) == 2, f"paging returned sub-channel ids {len(set(ids))} distinct of 2"

    first, token = _sub_page(messaging, channel, moderator)
    assert len(first) == 1 and token, (
        f"a MaxResults=1 page of two sub-channels held {len(first)} entries and "
        f"{'a' if token else 'no'} NextToken"
    )

    got = _refusal(lambda: _sub_page(messaging, channel, moderator, "unissued-" + "0" * 32))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListSubChannels': "
        "decoding error; possible tampering detected",
    ), f"an unissued NextToken drew {got!r}"

    second, last = _sub_page(messaging, channel, moderator, token)
    assert len(second) == 1 and last is None, (
        f"the issued token, used after the refusal, gave {len(second)} entries and "
        f"{'a further' if last else 'no'} NextToken; expected the last one"
    )
    assert {first[0]["SubChannelId"], second[0]["SubChannelId"]} == set(ids), (
        "the two pages did not list the two sub-channels the full read found"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
