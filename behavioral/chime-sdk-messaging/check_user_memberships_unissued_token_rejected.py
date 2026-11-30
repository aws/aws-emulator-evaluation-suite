"""user-memberships-unissued-token-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-memberships-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned: it is not offered in every Region, and a channel lives
# in the Region of the AppInstance that owns it.
_REGION = "us-east-1"
# Base64 of a payload whose first two bytes are "zz" (0x7a7a): never a token the service minted.
_UNISSUED = "enotYS1oYW5kLW1hZGUtcGFnZS1tYXJrZXI="
_REFUSAL = (
    "Pagination token exception in operation 'ListChannelMembershipsForAppInstanceUser': "
    "invalid payload wrapping schema 31354"
)


def _drop(undo):
    """A teardown that tolerates only NotFoundException and raises on every other failure."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _all_memberships(fetch):
    """Channel ARNs across every NextToken page of the member's listing, at most 10 pages."""
    arns, token = [], None
    for _ in range(10):
        resp = fetch(token)
        arns.extend(m["ChannelSummary"]["ChannelArn"] for m in resp["ChannelMemberships"])
        token = resp.get("NextToken")
        if not token:
            break
    return arns


def _refused_with(fn):
    """The (code, message) ``fn`` fails with; returning normally fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got a response {out!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChannelMembershipsForAppInstanceUser refuses a NextToken it never issued with
    ValidationException, while its own token for the same user still returns the remaining channel.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-memtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_drop(lambda: identity.delete_app_instance(AppInstanceArn=instance)))

    member = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-joiner-"),
        Name="joiner",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_drop(lambda: identity.delete_app_instance_user(AppInstanceUserArn=member)))

    rooms = []
    for name in ("room-north", "room-south"):
        arn = messaging.create_channel(
            AppInstanceArn=instance, Name=name, Mode="UNRESTRICTED", Privacy="PUBLIC",
            ChimeBearer=member, ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_drop(lambda a=arn: messaging.delete_channel(ChannelArn=a, ChimeBearer=member)))
        rooms.append(arn)

    def memberships(token=None):
        kwargs = {"ChimeBearer": member, "MaxResults": 1}
        if token is not None:
            kwargs["NextToken"] = token
        return messaging.list_channel_memberships_for_app_instance_user(**kwargs)

    # A new channel's creator membership may index late; wait until the listing holds both rooms.
    deadline = time.monotonic() + 60
    while sorted(_all_memberships(memberships)) != sorted(rooms):
        if time.monotonic() > deadline:
            raise AssertionError(f"the membership listing never converged on the {len(rooms)} channels joined")
        time.sleep(2)

    head = memberships()
    issued = head.get("NextToken")
    assert len(head["ChannelMemberships"]) == 1 and issued, (
        f"a one-per-page read for a member of {len(rooms)} channels gave "
        f"{len(head['ChannelMemberships'])} membership(s), token present={bool(issued)}"
    )

    got = _refused_with(lambda: memberships(_UNISSUED))
    assert got == ("ValidationException", _REFUSAL), (
        f"a NextToken the service never issued was answered with {got!r}"
    )

    # The legal neighbour: the token the service issued, on the identical request, is accepted.
    walked = [head["ChannelMemberships"][0]["ChannelSummary"]["ChannelArn"]]
    token = issued
    for _ in range(10):
        resp = memberships(token)
        walked.extend(m["ChannelSummary"]["ChannelArn"] for m in resp["ChannelMemberships"])
        token = resp.get("NextToken")
        if not token:
            break
    assert sorted(walked) == sorted(rooms), (
        f"resuming from the issued token produced {len(walked)} membership(s) "
        f"({len(set(walked))} distinct), expected each of the {len(rooms)} channels once"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
