"""list-channel-bans-pages-every-ban-once."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-bans-pages-every-ban-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in every Region; an AppInstance and its channels live in
# us-east-1, one of the Regions that offers it.
_REGION = "us-east-1"
_BANNED = 5
_PAGE = 2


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


def _new_user(ctx, identity, instance, label):
    arn = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name(f"sim2real-ban-{label}-"),
        Name=label,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
        "NotFoundException",
    ))
    return arn


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListChannelBans pages of at most MaxResults chain by NextToken until the last carries none,
    and together they hold every banned user exactly once and no unbanned member.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-ban-pages-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=instance), "NotFoundException"
    ))
    owner = _new_user(ctx, identity, instance, "owner")
    bystander = _new_user(ctx, identity, instance, "bystander")
    banned = {_new_user(ctx, identity, instance, f"b{i}") for i in range(_BANNED)}

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-ban-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=owner),
        "NotFoundException",
    ))
    messaging.create_channel_membership(
        ChannelArn=channel, MemberArn=bystander, Type="DEFAULT", ChimeBearer=owner
    )
    for member in sorted(banned):
        messaging.create_channel_ban(ChannelArn=channel, MemberArn=member, ChimeBearer=owner)

    pages, token = [], None
    while len(pages) <= _BANNED:
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channel_bans(
            ChannelArn=channel, ChimeBearer=owner, MaxResults=_PAGE, **kwargs
        )
        pages.append([b["Member"]["Arn"] for b in page["ChannelBans"]])
        token = page.get("NextToken")
        if not token:
            break
    assert not token, f"ListChannelBans still returned a NextToken after {len(pages)} pages"

    sizes = [len(p) for p in pages]
    assert all(size <= _PAGE for size in sizes), (
        f"a page held more than MaxResults={_PAGE} bans: page sizes {sizes!r}"
    )
    assert len(sizes) >= 3, (
        f"{_BANNED} bans at MaxResults={_PAGE} came back in {len(sizes)} page(s): {sizes!r}"
    )
    listed = [arn for p in pages for arn in p]
    assert len(listed) == len(set(listed)), (
        f"a ban was repeated across pages: {len(listed)} entries, {len(set(listed))} distinct"
    )
    assert set(listed) == banned, (
        f"the pages listed {len(set(listed) & banned)} of the {_BANNED} bans and "
        f"{len(set(listed) - banned)} other entries"
    )
    assert bystander not in listed, "an unbanned member appeared among the bans"

    whole = messaging.list_channel_bans(ChannelArn=channel, ChimeBearer=owner, MaxResults=50)
    assert "NextToken" not in whole or not whole["NextToken"], (
        "a single page large enough for every ban still returned a NextToken"
    )
    assert {b["Member"]["Arn"] for b in whole["ChannelBans"]} == banned, (
        f"one large page held {len(whole['ChannelBans'])} bans, expected all {_BANNED}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
