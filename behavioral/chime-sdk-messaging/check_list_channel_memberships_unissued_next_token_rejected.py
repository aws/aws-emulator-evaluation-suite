"""list-channel-memberships-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-memberships-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is not served in every Region; an AppInstance and its channels live in
# us-east-1, one of the Regions that offers it.
_REGION = "us-east-1"
_MEMBERS = 3
_UNISSUED = base64.b64encode(b"page-cursor-this-service-never-minted").decode()
# The decoded token's leading two bytes are read as a big-endian schema number.
_WRAPPER = int.from_bytes(b"pa", "big")
_REFUSED = (
    "Pagination token exception in operation 'ListChannelMemberships': "
    f"invalid payload wrapping schema {_WRAPPER}"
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


def _refused(call):
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _roster(messaging, channel, bearer):
    members, token = [], None
    for _ in range(20):
        extra = {"NextToken": token} if token else {}
        page = messaging.list_channel_memberships(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=1, **extra
        )
        members += [m["Member"]["Arn"] for m in page["ChannelMemberships"]]
        token = page.get("NextToken")
        if not token:
            return members
    raise AssertionError("ListChannelMemberships kept returning a NextToken after 20 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListChannelMemberships refuses a NextToken it never minted with ValidationException naming
    the decoded schema, and the roster it pages by its own tokens is unchanged by the refusal.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    app = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-memtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_teardown(
        lambda: identity.delete_app_instance(AppInstanceArn=app), "NotFoundException"
    ))
    people = []
    for label in ["creator"] + [f"m{i}" for i in range(_MEMBERS)]:
        user = identity.create_app_instance_user(
            AppInstanceArn=app,
            AppInstanceUserId=ctx.unique_name(f"sim2real-memtok-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda u=user: identity.delete_app_instance_user(AppInstanceUserArn=u),
            "NotFoundException",
        ))
        people.append(user)
    creator, members = people[0], set(people[1:])

    channel = messaging.create_channel(
        AppInstanceArn=app,
        Name=ctx.unique_name("sim2real-memtok-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=creator,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=creator),
        "NotFoundException",
    ))
    for member in sorted(members):
        messaging.create_channel_membership(
            ChannelArn=channel, MemberArn=member, Type="DEFAULT", ChimeBearer=creator
        )

    # The channel's creator is a member of it beside the members it added.
    expected = members | {creator}
    before = _roster(messaging, channel, creator)
    assert sorted(before) == sorted(expected), (
        f"paging the roster one member at a time gave {len(before)} entries "
        f"({len(set(before) & members)} of the {_MEMBERS} added members, "
        f"creator listed: {creator in before})"
    )

    got = _refused(lambda: messaging.list_channel_memberships(
        ChannelArn=channel, ChimeBearer=creator, MaxResults=1, NextToken=_UNISSUED
    ))
    assert got == ("ValidationException", _REFUSED), (
        f"an unminted NextToken got {got!r}, expected ('ValidationException', {_REFUSED!r})"
    )

    after = _roster(messaging, channel, creator)
    assert sorted(after) == sorted(before), (
        f"after the refusal the roster paged to {len(after)} entries, before it was {len(before)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
