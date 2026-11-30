"""search-channels-members-equals-pages-new-channel."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-channels-members-equals-pages-new-channel"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is served from us-east-1; channels live in their AppInstance's Region.
_REGION = "us-east-1"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _search(messaging, bearer, operator, members):
    """Every channel arn a MEMBERS search returns, paged one channel at a time."""
    out, token = [], None
    for _ in range(12):
        page = messaging.search_channels(
            ChimeBearer=bearer, MaxResults=1,
            Fields=[{"Key": "MEMBERS", "Operator": operator, "Values": members}],
            **({"NextToken": token} if token else {}),
        )
        assert len(page["Channels"]) <= 1, (
            f"a MaxResults=1 search page held {len(page['Channels'])} channels"
        )
        out.extend(c["ChannelArn"] for c in page["Channels"])
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError("SearchChannels still issued tokens after 12 pages")


def _converge(read, want, what):
    """Poll ``read()`` until it equals ``want`` as a sorted list; raise naming the last read."""
    deadline = time.monotonic() + 90
    while True:
        got = read()
        if sorted(got) == sorted(want) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(got) == sorted(want), (
        f"{what}: last read listed {len(got)} entries ({len(set(got))} distinct, "
        f"{len(set(got) & set(want))} of the {len(want)} expected)"
    )
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MEMBERS search pages every matching channel once, finds a channel created just before,
    and EQUALS drops a channel once it gains a member while INCLUDES keeps it.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app_instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-search-ai-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=app_instance),
                             "NotFoundException"))

    users = []
    for role in ("owner", "guest"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=app_instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-search-{role}-"),
            Name=role,
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        users.append(arn)
    owner, guest = users

    def new_channel(n):
        arn = messaging.create_channel(
            AppInstanceArn=app_instance,
            Name=ctx.unique_name(f"sim2real-search-ch{n}-"),
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=owner),
            "NotFoundException"))
        return arn

    channels = [new_channel(n) for n in range(3)]
    _converge(lambda: _search(messaging, owner, "EQUALS", [owner]), channels,
              "EQUALS [owner] over the owner's three channels")

    channels.append(new_channel(3))
    _converge(lambda: _search(messaging, owner, "EQUALS", [owner]), channels,
              "EQUALS [owner] after a fourth channel was created")

    joined = channels[0]
    messaging.create_channel_membership(
        ChannelArn=joined, MemberArn=guest, Type="DEFAULT", ChimeBearer=owner)
    _converge(lambda: _search(messaging, owner, "EQUALS", [owner]), channels[1:],
              "EQUALS [owner] once one channel also holds a guest")
    _converge(lambda: _search(messaging, owner, "INCLUDES", [owner]), channels,
              "INCLUDES [owner] once one channel also holds a guest")
    _converge(lambda: _search(messaging, owner, "EQUALS", [owner, guest]), [joined],
              "EQUALS [owner, guest]")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
