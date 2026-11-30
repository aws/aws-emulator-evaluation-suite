"""list-channel-moderators-reflects-promotion-and-demotion."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-moderators-reflects-promotion-and-demotion"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Messaging is served only from us-east-1 and eu-central-1, and a channel is addressable only
# through the Region of the AppInstance that holds it.
_REGION = "us-east-1"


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


def _moderators(messaging, channel, bearer):
    """Arn -> Name for every moderator of ``channel``, across all pages."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channel_moderators(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **kwargs
        )
        for entry in page["ChannelModerators"]:
            found[entry["Moderator"]["Arn"]] = entry["Moderator"].get("Name")
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("moderator listing still issued a NextToken after 20 pages")


def _settle(read, holds, what, budget_s=60.0):
    """Poll ``read()`` until ``holds`` accepts it; a listing may trail the write it follows."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if holds(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; last listing {value!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A user promoted with CreateChannelModerator appears in ListChannelModerators under its name,
    beside the moderator already there, and drops out of the list again once demoted.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modlist-"),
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
    first = new_user("first-moderator")
    second = new_user("second-moderator")
    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-modlist-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(lambda: messaging.delete_channel(ChannelArn=channel,
                                                              ChimeBearer=owner),
                             "NotFoundException"))

    messaging.create_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=first, ChimeBearer=owner
    )
    before = _settle(lambda: _moderators(messaging, channel, owner),
                     lambda m: first in m, "the first moderator never appeared")
    assert second not in before, "a user not yet promoted is already listed as a moderator"

    messaging.create_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=second, ChimeBearer=owner
    )
    after = _settle(lambda: _moderators(messaging, channel, owner),
                    lambda m: second in m, "the newly promoted moderator never appeared")
    assert after[second] == "second-moderator", (
        f"the promoted moderator is listed under the name {after[second]!r}, "
        f"expected 'second-moderator'"
    )
    assert after.get(first) == "first-moderator", (
        f"the earlier moderator is listed as {after.get(first)!r} after the second promotion, "
        f"expected 'first-moderator'"
    )
    assert set(after) - set(before) == {second}, (
        f"the promotion added {len(set(after) - set(before))} entries, expected exactly one"
    )

    described = messaging.describe_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=second, ChimeBearer=owner
    )["ChannelModerator"]
    assert described["Moderator"]["Arn"] == second, "DescribeChannelModerator names another user"

    messaging.delete_channel_moderator(
        ChannelArn=channel, ChannelModeratorArn=second, ChimeBearer=owner
    )
    demoted = _settle(lambda: _moderators(messaging, channel, owner),
                      lambda m: second not in m, "the demoted moderator stayed listed")
    assert first in demoted, "demoting one moderator also removed the other from the list"
    assert set(demoted) == set(before), (
        f"after demotion the list differs from before the promotion by "
        f"{len(set(demoted) ^ set(before))} entries"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
