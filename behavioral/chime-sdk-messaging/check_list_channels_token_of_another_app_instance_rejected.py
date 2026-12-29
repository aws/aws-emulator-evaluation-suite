"""list-channels-token-of-another-app-instance-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-token-of-another-app-instance-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned; its AppInstances and channels live in us-east-1.
_REGION = "us-east-1"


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


def _public_page(messaging, instance, bearer, token=None):
    """One single-entry PUBLIC ListChannels page: (channel ARNs, NextToken or None)."""
    extra = {"NextToken": token} if token is not None else {}
    page = messaging.list_channels(
        AppInstanceArn=instance, Privacy="PUBLIC", ChimeBearer=bearer, MaxResults=1, **extra)
    return [c["ChannelArn"] for c in page["Channels"]], page.get("NextToken")


def _public_walk(messaging, instance, bearer, ctx):
    """Every PUBLIC channel of ``instance`` across single-entry pages, in page order."""
    seen, token = [], None
    while True:
        arns, token = _public_page(messaging, instance, bearer, token)
        seen.extend(arns)
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError(f"ListChannels still issued tokens after {len(seen)} channels")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NextToken ListChannels issued for one AppInstance is refused with ValidationException
    when presented for a second AppInstance, and still resumes the listing it came from.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    estates = {}
    for side in ("north", "south"):
        instance = identity.create_app_instance(
            Name=ctx.unique_name(f"sim2real-chtok-{side}-"),
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceArn"]
        ctx.on_cleanup(_teardown(
            lambda a=instance: identity.delete_app_instance(AppInstanceArn=a),
            "NotFoundException"))
        assert re.fullmatch(
            rf"arn:aws[-a-z]*:chime:{re.escape(_REGION)}:{ctx.account}:app-instance/[-0-9a-f]+",
            instance), f"CreateAppInstance answered an ARN of unexpected shape: {instance!r}"

        user = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-chtok-{side}-u-"),
            Name=f"host-{side}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=user: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        assert user.startswith(f"{instance}/user/"), f"user ARN outside its AppInstance: {user!r}"

        channels = set()
        for n in (1, 2):
            arn = messaging.create_channel(
                AppInstanceArn=instance,
                Name=f"{side}-lounge-{n}",
                Mode="UNRESTRICTED",
                Privacy="PUBLIC",
                ChimeBearer=user,
                ClientRequestToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelArn"]
            ctx.on_cleanup(_teardown(
                lambda a=arn, u=user: messaging.delete_channel(ChannelArn=a, ChimeBearer=u),
                "NotFoundException"))
            assert arn.startswith(f"{instance}/channel/"), (
                f"channel ARN outside its AppInstance: {arn!r}")
            channels.add(arn)
        estates[side] = (instance, user, channels)

    # A channel may reach the listing a moment after CreateChannel answers.
    deadline = time.monotonic() + 60
    while True:
        walks = {s: _public_walk(messaging, i, u, ctx) for s, (i, u, _) in estates.items()}
        if all(set(walks[s]) == estates[s][2] for s in estates) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for side, (_, _, channels) in estates.items():
        assert sorted(walks[side]) == sorted(channels), (
            f"the {side} AppInstance listed {len(walks[side])} channels "
            f"({len(set(walks[side]))} distinct), expected exactly its own {len(channels)}"
        )

    north, north_user, north_channels = estates["north"]
    south, south_user, south_channels = estates["south"]
    first, token = _public_page(messaging, north, north_user)
    assert len(first) == 1 and isinstance(token, str) and token, (
        f"a one-entry page of two channels held {len(first)} entries and NextToken {bool(token)!r}"
    )

    got = _refused(lambda: _public_page(messaging, south, south_user, token))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'ListChannels': "
        "filter parameters changed in the request",
    ), f"the north listing's token presented for the south AppInstance drew {got!r}"

    rest, last = _public_page(messaging, north, north_user, token)
    assert last is None and set(first + rest) == north_channels, (
        f"the token on its own AppInstance then listed {len(rest)} more channels and NextToken "
        f"{bool(last)!r}; expected the remaining north channel and no token"
    )
    assert set(_public_walk(messaging, south, south_user, ctx)) == south_channels, (
        "the south AppInstance's channels changed after the refused page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
