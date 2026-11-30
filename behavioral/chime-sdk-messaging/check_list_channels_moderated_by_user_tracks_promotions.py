"""list-channels-moderated-by-user-tracks-promotions."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-moderated-by-user-tracks-promotions"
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


def _moderated(messaging, user):
    """Every channel ``user`` moderates, one per page, as ``(arn, name)`` in listed order."""
    out, token = [], None
    for _ in range(10):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channels_moderated_by_app_instance_user(
            ChimeBearer=user, MaxResults=1, **kwargs
        )
        assert len(page["Channels"]) <= 1, (
            f"MaxResults=1 returned a page of {len(page['Channels'])} channels"
        )
        out.extend((c["ChannelSummary"]["ChannelArn"], c["ChannelSummary"]["Name"])
                   for c in page["Channels"])
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError(f"the listing still issued a NextToken after {len(out)} channels")


def _until(messaging, user, want):
    """Poll the moderated-channel walk until it names exactly the ARNs in ``want``."""
    deadline = time.monotonic() + _SETTLE_S
    while True:
        listed = _moderated(messaging, user)
        if {arn for arn, _ in listed} == want:
            return listed
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {_SETTLE_S}s the user was listed as moderating {len(listed)} channel(s), "
                f"{len({a for a, _ in listed} & want)} of the {len(want)} expected"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A user promoted to moderator of two of three channels is listed, one channel per page,
    as moderating exactly those two; once demoted from one, only the other remains listed.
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
    _assert_arn("CreateAppInstance", instance,
                rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(ctx.account)}:app-instance/[^/]+",
                "arn:aws:chime:<region>:<account>:app-instance/<id>")

    def user(label):
        user_id = ctx.unique_name(f"sim2real-{label}-")
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=user_id,
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda: identity.delete_app_instance_user(AppInstanceUserArn=arn),
            "NotFoundException"))
        _assert_arn("CreateAppInstanceUser", arn,
                    rf"{re.escape(instance)}/user/{re.escape(user_id)}",
                    "<app-instance arn>/user/<AppInstanceUserId>")
        return arn

    owner = user("owner")
    deputy = user("deputy")

    channels = {}
    for label in ("north", "south", "west"):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=f"sim2real-{label}",
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=owner),
            "NotFoundException"))
        _assert_arn("CreateChannel", arn, rf"{re.escape(instance)}/channel/[^/]+",
                    "<app-instance arn>/channel/<id>")
        channels[label] = arn

    for label in ("north", "south"):
        messaging.create_channel_moderator(
            ChannelArn=channels[label], ChannelModeratorArn=deputy, ChimeBearer=owner
        )

    listed = _until(messaging, deputy, {channels["north"], channels["south"]})
    assert len(listed) == 2, (
        f"the one-per-page walk returned {len(listed)} entries for 2 channels; one repeated"
    )
    assert sorted(name for _, name in listed) == ["sim2real-north", "sim2real-south"], (
        f"moderated channels were listed with names {sorted(n for _, n in listed)!r}"
    )

    owner_view = _until(messaging, owner, set(channels.values()))
    assert len(owner_view) == 3, (
        f"the creator was listed as moderating {len(owner_view)} entries, expected its 3 channels"
    )

    messaging.delete_channel_moderator(
        ChannelArn=channels["north"], ChannelModeratorArn=deputy, ChimeBearer=owner
    )
    after = _until(messaging, deputy, {channels["south"]})
    assert [name for _, name in after] == ["sim2real-south"], (
        f"after demotion from one channel the user was listed on {[n for _, n in after]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
