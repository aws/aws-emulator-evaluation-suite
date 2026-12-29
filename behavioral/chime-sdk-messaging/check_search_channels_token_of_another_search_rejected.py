"""search-channels-token-of-another-search-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-channels-token-of-another-search-rejected"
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


def _search_page(messaging, bearer, member, token=None):
    """One single-entry page of channels holding both ``bearer`` and ``member``.

    A non-admin bearer must name itself among the MEMBERS values.
    """
    extra = {"NextToken": token} if token is not None else {}
    page = messaging.search_channels(
        ChimeBearer=bearer,
        Fields=[{"Key": "MEMBERS", "Operator": "INCLUDES", "Values": [bearer, member]}],
        MaxResults=1,
        **extra,
    )
    return [c["ChannelArn"] for c in page["Channels"]], page.get("NextToken")


def _search_walk(messaging, bearer, member, ctx):
    """Every channel holding ``bearer`` and ``member`` across single-entry pages, in order."""
    seen, token = [], None
    while True:
        arns, token = _search_page(messaging, bearer, member, token)
        seen.extend(arns)
        if not token:
            return seen
        if (ctx.time_left() or 900.0) < 30:
            raise AssertionError(f"SearchChannels still issued tokens after {len(seen)} channels")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NextToken SearchChannels issued for one MEMBERS filter is refused with
    ValidationException when sent with another member's filter, and still resumes its own search.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-srchtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))
    assert re.fullmatch(
        rf"arn:aws[-a-z]*:chime:{re.escape(_REGION)}:{ctx.account}:app-instance/[-0-9a-f]+",
        instance), f"CreateAppInstance answered an ARN of unexpected shape: {instance!r}"

    people = {}
    for label in ("host", "willow", "aspen"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-srchtok-{label}-"),
            Name=f"person-{label}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        assert arn.startswith(f"{instance}/user/"), f"user ARN outside its AppInstance: {arn!r}"
        people[label] = arn
    host = people["host"]

    rooms = {"willow": set(), "aspen": set()}
    for label in rooms:
        for n in (1, 2):
            arn = messaging.create_channel(
                AppInstanceArn=instance,
                Name=f"{label}-hall-{n}",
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
            rooms[label].add(arn)

    # Search reads an index a new membership may reach a moment after it is written.
    deadline = time.monotonic() + 90
    while True:
        walks = {k: _search_walk(messaging, host, people[k], ctx) for k in rooms}
        if all(set(walks[k]) == rooms[k] for k in rooms) or time.monotonic() > deadline:
            break
        time.sleep(2)
    for label, channels in rooms.items():
        assert sorted(walks[label]) == sorted(channels), (
            f"searching for {label!r} found {len(walks[label])} channels "
            f"({len(set(walks[label]))} distinct), expected exactly its {len(channels)}"
        )

    first, token = _search_page(messaging, host, people["willow"])
    assert len(first) == 1 and isinstance(token, str) and token, (
        f"a one-entry search page of two matches held {len(first)} entries and "
        f"NextToken {bool(token)!r}"
    )

    got = _refused(lambda: _search_page(messaging, host, people["aspen"], token))
    assert got == (
        "ValidationException",
        "Pagination token exception in operation 'SearchChannels': "
        "filter parameters changed in the request",
    ), f"willow's search token presented with aspen's filter drew {got!r}"

    rest, last = _search_page(messaging, host, people["willow"], token)
    assert last is None and set(first + rest) == rooms["willow"], (
        f"the token on its own search then found {len(rest)} more channels and NextToken "
        f"{bool(last)!r}; expected willow's remaining channel and no token"
    )
    assert set(_search_walk(messaging, host, people["aspen"], ctx)) == rooms["aspen"], (
        "aspen's search results changed after the refused page"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
