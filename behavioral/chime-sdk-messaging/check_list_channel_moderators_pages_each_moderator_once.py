"""list-channel-moderators-pages-each-moderator-once."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-moderators-pages-each-moderator-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served only from us-east-1 and eu-central-1, and a channel is addressable only
# through the Region of the AppInstance that holds it.
_REGION = "us-east-1"
_PAGE = 2
_PROMOTED = 5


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


def _walk(messaging, channel, bearer):
    """Every page of moderators at ``_PAGE`` per call, as a list of (arns, token) pairs."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channel_moderators(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=_PAGE, **kwargs
        )
        token = page.get("NextToken")
        pages.append(([m["Moderator"]["Arn"] for m in page["ChannelModerators"]], token))
        if not token:
            return pages
    raise AssertionError(f"moderator listing still issued a NextToken after 20 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListChannelModerators two at a time follows each NextToken to a last page without one,
    and the pages together hold every moderator exactly once, the same set one large page returns.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modpage-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    def new_user(label):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(lambda a=arn: identity.delete_app_instance_user(
            AppInstanceUserArn=a), "NotFoundException"))
        return arn

    owner = new_user("owner")
    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-modpage-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=owner),
                             "NotFoundException"))

    promoted = set()
    for i in range(_PROMOTED):
        user = new_user(f"mod{i}")
        messaging.create_channel_moderator(
            ChannelArn=channel, ChannelModeratorArn=user, ChimeBearer=owner
        )
        promoted.add(user)

    whole = messaging.list_channel_moderators(
        ChannelArn=channel, ChimeBearer=owner, MaxResults=50
    )
    assert "NextToken" not in whole, (
        f"a 50-entry page over {len(promoted)} promoted moderators still issued a NextToken"
    )
    whole_arns = [m["Moderator"]["Arn"] for m in whole["ChannelModerators"]]
    assert promoted <= set(whole_arns), (
        f"one large page is missing {len(promoted - set(whole_arns))} of the "
        f"{len(promoted)} promoted moderators; it listed {len(whole_arns)}"
    )

    pages = _walk(messaging, channel, owner)
    sizes = [len(arns) for arns, _ in pages]
    assert all(n <= _PAGE for n in sizes), f"MaxResults={_PAGE} returned page sizes {sizes!r}"
    assert all(token for _, token in pages[:-1]), (
        f"a page before the last carried no NextToken; page sizes were {sizes!r}"
    )
    assert pages[-1][1] is None, "the last page still carried a NextToken"
    expected_pages = -(-len(whole_arns) // _PAGE)
    assert len(pages) == expected_pages, (
        f"{len(whole_arns)} moderators at {_PAGE} per page took {len(pages)} pages, "
        f"expected {expected_pages}; sizes {sizes!r}"
    )
    paged = [arn for arns, _ in pages for arn in arns]
    assert len(paged) == len(set(paged)), (
        f"paging repeated {len(paged) - len(set(paged))} moderator(s) across {sizes!r}"
    )
    assert set(paged) == set(whole_arns), (
        f"paging lost {len(set(whole_arns) - set(paged))} and added "
        f"{len(set(paged) - set(whole_arns))} moderator(s) against the single-page listing"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
