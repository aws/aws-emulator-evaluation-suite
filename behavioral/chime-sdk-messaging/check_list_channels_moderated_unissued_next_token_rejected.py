"""list-channels-moderated-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-moderated-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in every Region; an AppInstance and its channels live in
# us-east-1, one of the Regions that offers it.
_REGION = "us-east-1"
_FORGED = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2UtdG9rZW4="
# The service reads the decoded token's first two bytes as a big-endian schema number.
_SCHEMA = int.from_bytes(base64.b64decode(_FORGED)[:2], "big")
_BAD_TOKEN = (
    "Pagination token exception in operation 'ListChannelsModeratedByAppInstanceUser': "
    f"invalid payload wrapping schema {_SCHEMA}"
)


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


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises AssertionError."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded where a refusal was expected: {got!r}")


def _moderated(messaging, bearer):
    names, token = set(), None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_channels_moderated_by_app_instance_user(
            ChimeBearer=bearer, MaxResults=1, **kwargs
        )
        names |= {c["ChannelSummary"]["ChannelArn"] for c in page["Channels"]}
        token = page.get("NextToken")
        if not token:
            return names
    raise AssertionError("ListChannelsModeratedByAppInstanceUser never stopped paging")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListChannelsModeratedByAppInstanceUser refuses a NextToken it never issued with
    ValidationException naming the schema it decoded, while the same caller's own pages,
    chained by the tokens the service did issue, still list every moderated channel.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=instance), "NotFoundException"
    ))
    moderator = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-modtok-user-"),
        Name="moderator",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance_user(AppInstanceUserArn=moderator),
        "NotFoundException",
    ))

    channels = set()
    for i in range(2):
        arn = messaging.create_channel(
            AppInstanceArn=instance,
            Name=ctx.unique_name(f"sim2real-modtok-ch{i}-"),
            Mode="RESTRICTED",
            Privacy="PRIVATE",
            ChimeBearer=moderator,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=moderator),
            "NotFoundException",
        ))
        channels.add(arn)

    listed = _moderated(messaging, moderator)
    assert listed == channels, (
        f"paging the creator's moderated channels found {len(listed & channels)} of "
        f"{len(channels)} and {len(listed - channels)} others"
    )

    got = _refusal(lambda: messaging.list_channels_moderated_by_app_instance_user(
        ChimeBearer=moderator, MaxResults=1, NextToken=_FORGED
    ))
    assert got == ("ValidationException", _BAD_TOKEN), (
        f"a NextToken the service never issued got {got!r}, "
        f"expected ('ValidationException', {_BAD_TOKEN!r})"
    )

    again = _moderated(messaging, moderator)
    assert again == channels, (
        f"after the refused token, paging found {len(again & channels)} of {len(channels)} "
        f"channels and {len(again - channels)} others"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
