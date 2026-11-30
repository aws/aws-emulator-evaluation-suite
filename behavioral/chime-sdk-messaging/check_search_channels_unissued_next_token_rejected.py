"""search-channels-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-channels-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Amazon Chime SDK messaging is served in us-east-1 and not in us-west-2; a channel lives in the
# Region of the AppInstance that owns it.
_REGION = "us-east-1"
_FORGED_TOKEN = "eyJwYWdlIjoyLCJvZmZzZXQiOjF9"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assert_arn(arn: str, account: str, resource: str, what: str) -> None:
    """``arn`` is a Chime ARN in this check's Region and account naming ``resource``."""
    pattern = rf"arn:aws:chime:{re.escape(_REGION)}:{re.escape(account)}:{resource}"
    assert re.fullmatch(pattern, arn), f"the {what} ARN does not have the documented shape: {arn!r}"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted instead of refused: {answer!r}")


def _member_search(messaging, bearer, **page):
    return messaging.search_channels(
        ChimeBearer=bearer,
        MaxResults=1,
        Fields=[{"Key": "MEMBERS", "Values": [bearer], "Operator": "INCLUDES"}],
        **page,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SearchChannels pages with the NextToken it issued, and refuses a token it never issued with
    a ValidationException instead of serving a page from it."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-srch-tok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    _assert_arn(instance, ctx.account, r"app-instance/[0-9a-f][0-9a-f-]*", "AppInstance")
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    owner_id = ctx.unique_name("sim2real-srch-owner-")
    owner = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=owner_id,
        Name="search owner",
        ClientRequestToken=uuid.uuid4().hex,
    )["AppInstanceUserArn"]
    assert owner == f"{instance}/user/{owner_id}", (
        f"the AppInstanceUser ARN is not its AppInstance ARN plus /user/<id>: {owner!r}"
    )
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner),
                             "NotFoundException"))

    channels = set()
    for label in ("first", "second"):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=ctx.unique_name(f"sim2real-srch-{label}-"),
            Mode="UNRESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=owner,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        assert re.fullmatch(rf"{re.escape(instance)}/channel/[0-9a-f][0-9a-f-]*", arn), (
            f"the channel ARN is not its AppInstance ARN plus /channel/<id>: {arn!r}"
        )
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=owner),
            "NotFoundException"))
        channels.add(arn)

    # Membership search is indexed after the write: poll until one-item pages cover both channels.
    seen, issued, paged = [], None, []
    for _ in range(20):
        first = _member_search(messaging, owner)
        issued = first.get("NextToken")
        seen = [c["ChannelArn"] for c in first["Channels"]]
        if issued and len(seen) == 1:
            second = _member_search(messaging, owner, NextToken=issued)
            paged = [c["ChannelArn"] for c in second["Channels"]]
            seen += paged
            if set(seen) == channels:
                break
        time.sleep(2)
    assert issued, f"a one-item search over two member channels issued no NextToken; saw {seen!r}"
    assert sorted(seen) == sorted(channels), (
        f"the issued NextToken paged to {len(seen)} channel(s), not each of the "
        f"{len(channels)} owned channels exactly once"
    )
    assert issued != _FORGED_TOKEN, "the service issued the very token used as the forgery"

    # The refusal's head names the token class and the operation; the detail after the colon
    # describes the token's decoded bytes and is not graded.
    code, message = _refusal(lambda: _member_search(messaging, owner, NextToken=_FORGED_TOKEN))
    got = (code, message.partition(":")[0])
    assert got == (
        "ValidationException", "Pagination token exception in operation 'SearchChannels'"
    ), (
        f"a NextToken the service never issued was answered with {(code, message)!r}"
    )

    # The issued token still pages after the refusal, to the very page it served before it: the
    # forgery neither poisoned nor restarted the cursor.
    again = _member_search(messaging, owner, NextToken=issued)
    resumed = [c["ChannelArn"] for c in again["Channels"]]
    assert resumed == paged, (
        f"after a forged NextToken was refused, the issued one served {len(resumed)} channel(s), "
        f"same page as before={resumed == paged!r}, first page again={resumed == seen[:1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
