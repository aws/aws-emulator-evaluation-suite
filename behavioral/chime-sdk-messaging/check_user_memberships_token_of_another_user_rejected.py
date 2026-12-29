"""user-memberships-token-of-another-user-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-memberships-token-of-another-user-rejected"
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


def _joined_page(messaging, user, token=None):
    """One single-entry page of the channels ``user`` belongs to, read as ``user`` itself."""
    extra = {"NextToken": token} if token is not None else {}
    page = messaging.list_channel_memberships_for_app_instance_user(
        AppInstanceUserArn=user, ChimeBearer=user, MaxResults=1, **extra)
    rows = page["ChannelMemberships"]
    return [r["ChannelSummary"]["ChannelArn"] for r in rows], page.get("NextToken")


def _joined_walk(messaging, user, ctx):
    """Every channel ``user`` belongs to across single-entry pages, in page order."""
    seen, token = [], None
    while True:
        arns, token = _joined_page(messaging, user, token)
        seen.extend(arns)
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError(f"the membership listing still issued tokens after {len(seen)}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NextToken a user's ListChannelMembershipsForAppInstanceUser issued is refused with
    ValidationException when a second user presents it for its own list, yet resumes the first.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-memtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:chime:{re.escape(_REGION)}:{ctx.account}:app-instance/[-0-9a-f]+",
        instance), f"CreateAppInstance answered an ARN of unexpected shape: {instance!r}"

    people = {}
    for label in ("host", "maple", "cedar"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-memtok-{label}-"),
            Name=f"person-{label}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/user/"), f"user ARN outside its AppInstance: {arn!r}"
        people[label] = arn
    host = people["host"]

    joined = {"maple": set(), "cedar": set()}
    for label in joined:
        for n in (1, 2):
            arn = messaging.create_channel(
                AppInstanceArn=instance,
                Name=f"{label}-club-{n}",
                Mode="RESTRICTED",
                Privacy="PRIVATE",
                ChimeBearer=host,
                ClientRequestToken=uuid.uuid4().hex,
                Tags=[{"Key": "sim2real", "Value": CHECK}],
            )["ChannelArn"]
            ctx.on_cleanup(_teardown(
                lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=host),
                "NotFoundException"))
            assert arn.startswith(f"{instance}/channel/"), (
                f"channel ARN outside its AppInstance: {arn!r}")
            messaging.create_channel_membership(
                ChannelArn=arn, MemberArn=people[label], Type="DEFAULT", ChimeBearer=host)
            joined[label].add(arn)

    # A membership may reach the listing a moment after CreateChannelMembership answers.
    deadline = time.monotonic() + 60
    while True:
        walks = {label: _joined_walk(messaging, people[label], ctx) for label in joined}
        if all(set(walks[k]) == joined[k] for k in joined) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for label, channels in joined.items():
        assert sorted(walks[label]) == sorted(channels), (
            f"user {label!r} listed {len(walks[label])} memberships "
            f"({len(set(walks[label]))} distinct), expected exactly its {len(channels)} channels"
        )

    maple, cedar = people["maple"], people["cedar"]
    first, token = _joined_page(messaging, maple)
    assert len(first) == 1 and isinstance(token, str) and token, (
        f"a one-entry page of two memberships held {len(first)} entries and "
        f"NextToken {bool(token)!r}"
    )

    got = _refused(lambda: _joined_page(messaging, cedar, token))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation "
        "'ListChannelMembershipsForAppInstanceUser': filter parameters changed in the request",
    ), f"maple's token presented by cedar for its own list drew {got!r}"

    rest, last = _joined_page(messaging, maple, token)
    assert last is None and set(first + rest) == joined["maple"], (
        f"the token on its own user then listed {len(rest)} more channels and NextToken "
        f"{bool(last)!r}; expected maple's remaining channel and no token"
    )
    assert set(_joined_walk(messaging, cedar, ctx)) == joined["cedar"], (
        "cedar's memberships changed after the refused page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
