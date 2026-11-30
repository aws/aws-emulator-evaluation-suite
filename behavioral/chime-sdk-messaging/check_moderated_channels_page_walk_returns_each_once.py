"""moderated-channels-page-walk-returns-each-once."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "moderated-channels-page-walk-returns-each-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned: it is not offered in every Region, and a channel lives
# in the Region of the AppInstance that owns it.
_REGION = "us-east-1"
_MODERATED = 3


def _gone_ok(undo):
    """Run a delete; only NotFoundException means the resource is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _walk(messaging, user, page_size):
    """Every page of the user's moderated channels, as lists of channel ARNs, plus the last token."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"ChimeBearer": user, "MaxResults": page_size}
        if token:
            kwargs["NextToken"] = token
        resp = messaging.list_channels_moderated_by_app_instance_user(**kwargs)
        pages.append([c["ChannelSummary"]["ChannelArn"] for c in resp["Channels"]])
        token = resp.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"the moderated-channel walk was still issuing tokens after 20 pages: {pages!r}")


def _until(read, ready, what, budget_s=60.0):
    """Re-read until ``ready(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Paging a user's moderated channels one per page follows NextToken to a last page without one,
    and the pages together hold each moderated channel exactly once and no unmoderated channel.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modpage-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_gone_ok(lambda: identity.delete_app_instance(AppInstanceArn=instance)))

    users = {}
    for role in ("creator", "moderator"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_gone_ok(lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a)))
        users[role] = arn
    creator, moderator = users["creator"], users["moderator"]

    channels = []
    for i in range(_MODERATED + 1):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=f"moderated-{i}",
            Mode="UNRESTRICTED",
            Privacy="PUBLIC",
            ChimeBearer=creator,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_gone_ok(lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=creator)))
        channels.append(arn)
    moderated, unmoderated = channels[:_MODERATED], channels[_MODERATED]
    for arn in moderated:
        messaging.create_channel_moderator(
            ChannelArn=arn, ChannelModeratorArn=moderator, ChimeBearer=creator
        )

    # One page holding everything is the reference set the one-per-page walk must reproduce.
    whole = _until(
        lambda: _walk(messaging, moderator, 50),
        lambda pages: sorted(a for p in pages for a in p) == sorted(moderated),
        f"a 50-per-page read never listed exactly the {_MODERATED} channels the user moderates",
    )
    assert len(whole) == 1, f"a 50-per-page read of {_MODERATED} channels took {len(whole)} pages: {whole!r}"

    pages = _walk(messaging, moderator, 1)
    oversized = [p for p in pages if len(p) > 1]
    assert not oversized, f"MaxResults=1 returned pages with more than one channel: {oversized!r}"
    seen = [a for p in pages for a in p]
    assert len(seen) == len(set(seen)), f"the walk returned a channel more than once: {pages!r}"
    assert sorted(seen) == sorted(moderated), (
        f"the one-per-page walk returned {len(seen)} channel(s) {seen!r}, "
        f"expected exactly the {_MODERATED} moderated ones {moderated!r}"
    )
    assert unmoderated not in seen, "the channel the user does not moderate appeared in the walk"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
