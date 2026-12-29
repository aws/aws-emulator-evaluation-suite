"""list-sub-channels-token-of-another-channel-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sub-channels-token-of-another-channel-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Elastic channels exist only in us-east-1.
_REGION = "us-east-1"

# Two memberships per sub-channel: a third member makes the channel scale out to a second one.
_TARGET = 2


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


def _sub_page(messaging, channel, bearer, token=None):
    """One single-entry ListSubChannels page: (SubChannelIds, NextToken or None)."""
    extra = {"NextToken": token} if token is not None else {}
    page = messaging.list_sub_channels(
        ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **extra)
    for sub in page["SubChannels"]:
        sub_id = sub.get("SubChannelId")
        assert isinstance(sub_id, str) and re.fullmatch(r"[-_a-zA-Z0-9]{1,128}", sub_id), (
            f"ListSubChannels answered a SubChannelId of unexpected shape: {sub_id!r}")
    return page["SubChannels"], page.get("NextToken")


def _sub_walk(messaging, channel, bearer, ctx):
    """Every sub-channel summary of ``channel`` across single-entry pages."""
    seen, token = [], None
    while True:
        subs, token = _sub_page(messaging, channel, bearer, token)
        seen.extend(subs)
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError(f"ListSubChannels still issued tokens after {len(seen)} entries")


def _settled(subs, members):
    """Two distinct sub-channels holding ``members`` memberships between them."""
    ids = {s["SubChannelId"] for s in subs}
    return len(subs) == 2 and len(ids) == 2 and sum(s["MembershipCount"] for s in subs) == members


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NextToken ListSubChannels issued for one elastic channel is refused with
    ValidationException when presented for a second one, and still resumes its own channel.

    Reference: https://docs.aws.amazon.com/chime-sdk/latest/dg/elastic-channels.html
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-subtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:chime:{re.escape(_REGION)}:{ctx.account}:app-instance/[-0-9a-f]+",
        instance), f"CreateAppInstance answered an ARN of unexpected shape: {instance!r}"

    people = []
    for label in ("lead", "oak", "pine", "elm"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-subtok-{label}-"),
            Name=f"person-{label}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/user/"), f"user ARN outside its AppInstance: {arn!r}"
        people.append(arn)
    lead, audience = people[0], people[1:]

    channels = {}
    for side in ("left", "right"):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=f"stage-{side}",
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=lead,
            ClientRequestToken=uuid.uuid4().hex,
            ElasticChannelConfiguration={
                "MaximumSubChannels": 2,
                "TargetMembershipsPerSubChannel": _TARGET,
                "MinimumMembershipPercentage": 1,
            },
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=lead),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/channel/"), f"channel ARN outside its AppInstance: {arn!r}"
        channels[side] = arn
        for member in audience:
            messaging.create_channel_membership(
                ChannelArn=arn, MemberArn=member, Type="DEFAULT", ChimeBearer=lead)

    # Sub-channel placement and scale-out settle a moment after the memberships are written.
    deadline = time.monotonic() + 120
    while True:
        walks = {s: _sub_walk(messaging, c, lead, ctx) for s, c in channels.items()}
        if all(_settled(w, len(audience)) for w in walks.values()) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for side, subs in walks.items():
        counts = sorted(s["MembershipCount"] for s in subs)
        assert _settled(subs, len(audience)), (
            f"elastic channel {side!r} settled into sub-channels holding {counts!r}, expected "
            f"two holding {len(audience)} members at a target of {_TARGET}"
        )

    left_ids = {s["SubChannelId"] for s in walks["left"]}
    right_ids = {s["SubChannelId"] for s in walks["right"]}
    first, token = _sub_page(messaging, channels["left"], lead)
    assert len(first) == 1 and isinstance(token, str) and token, (
        f"a one-entry page of two sub-channels held {len(first)} entries and "
        f"NextToken {bool(token)!r}"
    )

    got = _refused(lambda: _sub_page(messaging, channels["right"], lead, token))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListSubChannels': "
        "filter parameters changed in the request",
    ), f"the left channel's token presented for the right channel drew {got!r}"

    rest, last = _sub_page(messaging, channels["left"], lead, token)
    paged = {s["SubChannelId"] for s in first + rest}
    assert last is None and paged == left_ids, (
        f"the token on its own channel then listed {len(rest)} more sub-channels and NextToken "
        f"{bool(last)!r}; expected the remaining left sub-channel and no token"
    )
    again = {s["SubChannelId"] for s in _sub_walk(messaging, channels["right"], lead, ctx)}
    assert again == right_ids, "the right channel's sub-channels changed after the refused page"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
