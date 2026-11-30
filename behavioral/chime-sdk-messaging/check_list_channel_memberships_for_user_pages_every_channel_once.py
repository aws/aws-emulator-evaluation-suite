"""list-channel-memberships-for-user-pages-every-channel-once."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-memberships-for-user-pages-every-channel-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in every Region; an AppInstance and its channels live in
# us-east-1, one of the Regions that offers it.
_REGION = "us-east-1"
_JOINED = 3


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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user listing its own channel memberships one per page follows each NextToken to a last
    page without one, and sees each joined channel exactly once and never a channel it did not join.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-forusr-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=app), "NotFoundException"
    ))
    users = {}
    for role in ("host", "joiner"):
        users[role] = identity.create_app_instance_user(
            AppInstanceArn=app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-forusr-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda u=users[role]: identity.delete_app_instance_user(AppInstanceUserArn=u),
            "NotFoundException",
        ))
    host, joiner = users["host"], users["joiner"]

    def open_channel(tag):
        arn = messaging.create_channel(
            AppInstanceArn=app,
            Name=ctx.unique_name(f"sim2real-forusr-{tag}-"),
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=host,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda: messaging.delete_channel(ChannelArn=arn, ChimeBearer=host),
            "NotFoundException",
        ))
        return arn

    joined = set()
    for n in range(_JOINED):
        arn = open_channel(f"j{n}")
        messaging.create_channel_membership(
            ChannelArn=arn, MemberArn=joiner, Type="DEFAULT", ChimeBearer=host
        )
        joined.add(arn)
    not_joined = open_channel("other")

    seen, cursor, pages = [], None, 0
    while pages < 2 * _JOINED + 2:
        extra = {"NextToken": cursor} if cursor else {}
        page = messaging.list_channel_memberships_for_app_instance_user(
            AppInstanceUserArn=joiner, ChimeBearer=joiner, MaxResults=1, **extra
        )
        pages += 1
        rows = page["ChannelMemberships"]
        assert len(rows) <= 1, f"a MaxResults=1 page held {len(rows)} memberships"
        seen += [r["ChannelSummary"]["ChannelArn"] for r in rows]
        cursor = page.get("NextToken")
        if not cursor:
            break
    assert not cursor, f"the listing was still handing out NextTokens after {pages} pages"

    assert len(seen) == len(set(seen)), (
        f"a channel repeated across pages: {len(seen)} rows for {len(set(seen))} channels"
    )
    assert set(seen) == joined, (
        f"the pages named {len(set(seen) & joined)} of the {_JOINED} joined channels and "
        f"{len(set(seen) - joined)} others"
    )
    assert not_joined not in seen, "a channel the user never joined was listed as a membership"
    assert pages >= _JOINED, (
        f"{_JOINED} memberships at one per page came back in only {pages} page(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
