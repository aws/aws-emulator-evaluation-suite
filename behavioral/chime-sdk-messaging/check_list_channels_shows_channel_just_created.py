"""list-channels-shows-channel-just-created."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channels-shows-channel-just-created"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned: it is not offered in every Region, and a channel lives
# in the Region of the AppInstance that owns it.
_REGION = "us-east-1"


def _ignore_missing(undo):
    """A cleanup whose delete raises unless the resource is already gone (NotFoundException)."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _public_channels(messaging, instance, bearer):
    """Every PUBLIC channel summary of the AppInstance, by ARN, across all NextToken pages."""
    found, token = {}, None
    for _ in range(20):
        kwargs = {"AppInstanceArn": instance, "Privacy": "PUBLIC", "ChimeBearer": bearer, "MaxResults": 2}
        if token:
            kwargs["NextToken"] = token
        resp = messaging.list_channels(**kwargs)
        for summary in resp["Channels"]:
            found[summary["ChannelArn"]] = summary
        token = resp.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListChannels still returned a NextToken after 20 pages")


def _poll(read, done, what, budget_s=60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}; last listing held {sorted(value)!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A public channel created just before is listed by ListChannels with the name, mode and
    metadata it was written with, beside an earlier one, while a private channel stays out.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-listch-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_ignore_missing(lambda: identity.delete_app_instance(AppInstanceArn=instance)))

    owner = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-lister-"),
        Name="lister",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_ignore_missing(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner)))

    def create(name, mode, privacy, metadata):
        arn = messaging.create_channel(
            AppInstanceArn=instance, Name=name, Mode=mode, Privacy=privacy, Metadata=metadata,
            ChimeBearer=owner, ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["ChannelArn"]
        ctx.on_cleanup(_ignore_missing(lambda: messaging.delete_channel(ChannelArn=arn, ChimeBearer=owner)))
        return arn

    hidden = create("private-room", "UNRESTRICTED", "PRIVATE", "kept out of the public list")
    first = create("first-room", "UNRESTRICTED", "PUBLIC", "written first")
    _poll(
        lambda: _public_channels(messaging, instance, owner),
        lambda listing: first in listing,
        "the first public channel never appeared in ListChannels",
    )

    latest = create("latest-room", "RESTRICTED", "PUBLIC", "written last")
    listing = _poll(
        lambda: _public_channels(messaging, instance, owner),
        lambda found: latest in found,
        "the channel created just before never appeared in ListChannels",
    )
    assert set(listing) == {first, latest}, (
        f"the AppInstance's PUBLIC listing held {len(listing)} channel(s), expected exactly the two "
        f"public ones; private one listed: {hidden in listing}"
    )
    got = {k: listing[latest].get(k) for k in ("Name", "Mode", "Privacy", "Metadata")}
    want = {"Name": "latest-room", "Mode": "RESTRICTED", "Privacy": "PUBLIC", "Metadata": "written last"}
    assert got == want, f"the newest channel was listed as {got!r}, expected {want!r}"
    still = {k: listing[first].get(k) for k in ("Name", "Mode", "Metadata")}
    assert still == {"Name": "first-room", "Mode": "UNRESTRICTED", "Metadata": "written first"}, (
        f"the earlier channel's summary changed to {still!r} after a later create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
