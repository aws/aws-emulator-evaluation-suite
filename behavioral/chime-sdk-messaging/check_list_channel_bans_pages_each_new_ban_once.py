"""list-channel-bans-pages-each-new-ban-once."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-bans-pages-each-new-ban-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging has no us-west-2 endpoint; us-east-1 hosts AppInstances and their channels.
_REGION = "us-east-1"
_SETTLE_S = 60


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes mean it is already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_arn(what, arn, pattern, shape):
    """Assert ``arn`` matches its documented ``pattern``; a mismatch names the shape, not the value."""
    assert isinstance(arn, str) and re.fullmatch(pattern, arn), (
        f"{what} returned an ARN of {len(arn or '')} characters, expected the shape {shape}"
    )


def _ban_pages(messaging, channel, bearer):
    """Each page of ListChannelBans at one ban per page, as a list of member ARN lists."""
    pages, token = [], None
    for _ in range(10):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channel_bans(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **kwargs
        )
        pages.append([(b["Member"]["Arn"], b["Member"].get("Name")) for b in page["ChannelBans"]])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListChannelBans still issued a NextToken after {len(pages)} pages")


def _settled_pages(messaging, channel, bearer, want):
    """Poll the one-per-page walk until it names exactly the ARNs in ``want``."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        pages = _ban_pages(messaging, channel, bearer)
        if {arn for page in pages for arn, _ in page} == want:
            return pages
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {_SETTLE_S}s ListChannelBans named {sum(map(len, pages))} ban(s), "
                f"{len({a for p in pages for a, _ in p} & want)} of the {len(want)} expected"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Three bans a moderator just placed each appear once across one-ban pages of ListChannelBans
    with the banned user's name, and a lifted ban drops out while the other two remain.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-bans-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    _assert_arn("CreateAppInstance", instance,
                rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}:app-instance/[^/]+",
                "arn:aws:chime:<region>:<account>:app-instance/<id>")

    users = {}
    for label in ("moderator", "alpha", "bravo", "charlie"):
        user_id = ctx.unique_name(f"sim2real-{label}-")
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=user_id,
            Name=f"user-{label}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        _assert_arn("CreateAppInstanceUser", arn,
                    rf"{re.escape(instance)}/user/{re.escape(user_id)}",
                    "<app-instance arn>/user/<AppInstanceUserId>")
        users[label] = arn
    moderator = users.pop("moderator")

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name="sim2real-banned-room",
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=moderator,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=moderator),
        "NotFoundException"))
    _assert_arn("CreateChannel", channel, rf"{re.escape(instance)}/channel/[^/]+",
                "<app-instance arn>/channel/<id>")

    for label, arn in users.items():
        placed = messaging.create_channel_ban(ChannelArn=channel, MemberArn=arn,
                                              ChimeBearer=moderator)
        assert placed["Member"]["Arn"] == arn, (
            f"CreateChannelBan for {label} echoed a different member: {placed['Member']!r}"
        )

    pages = _settled_pages(messaging, channel, moderator, set(users.values()))
    assert all(len(page) <= 1 for page in pages), (
        f"MaxResults=1 returned pages of sizes {[len(p) for p in pages]!r}"
    )
    listed = [entry for page in pages for entry in page]
    assert len(listed) == 3, (
        f"the walk returned {len(listed)} entries for 3 distinct bans; a ban repeated or was lost"
    )
    names = {arn: name for arn, name in listed}
    for label, arn in users.items():
        assert names[arn] == f"user-{label}", (
            f"the ban on {label} listed the name {names[arn]!r}, expected 'user-{label}'"
        )

    messaging.delete_channel_ban(ChannelArn=channel, MemberArn=users["bravo"],
                                 ChimeBearer=moderator)
    remaining = {users["alpha"], users["charlie"]}
    after = _settled_pages(messaging, channel, moderator, remaining)
    after_listed = [arn for page in after for arn, _ in page]
    assert len(after_listed) == 2, (
        f"after lifting one of three bans the walk returned {len(after_listed)} entries, expected 2"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
