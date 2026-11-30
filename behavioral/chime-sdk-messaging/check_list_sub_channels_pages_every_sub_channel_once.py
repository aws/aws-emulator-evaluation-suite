"""list-sub-channels-pages-every-sub-channel-once."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-sub-channels-pages-every-sub-channel-once"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Elastic channels are offered only in us-east-1, whatever Region the run uses.
_REGION = "us-east-1"
_MEMBERS = 6
_PER_SUB_CHANNEL = 2
_MAX_SUB_CHANNELS = 3
_BALANCE_S = 120
# The model's SubChannelId pattern, 1 to 128 characters.
_SUB_CHANNEL_ID = re.compile(r"[-_a-zA-Z0-9]{1,128}")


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


def _walk(messaging, channel, bearer, size):
    """The list of every ListSubChannels page at ``size`` per page, in order."""
    pages, token = [], None
    for _ in range(20):
        kwargs = {"NextToken": token} if token else {}
        page = messaging.list_sub_channels(
            ChannelArn=channel, ChimeBearer=bearer, MaxResults=size, **kwargs
        )
        pages.append(page["SubChannels"])
        token = page.get("NextToken")
        if not token:
            return pages
    raise AssertionError(f"ListSubChannels still issued a NextToken after {len(pages)} pages")


def _balanced(messaging, channel, bearer):
    """The single-page sub-channel list once it accounts for every member added."""
    deadline = time.monotonic() + _BALANCE_S
    while True:
        (subs,) = _walk(messaging, channel, bearer, 50)
        counted = sum(s["MembershipCount"] for s in subs)
        if counted == _MEMBERS and len(subs) == _MAX_SUB_CHANNELS:
            return subs
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {_BALANCE_S}s ListSubChannels showed {len(subs)} sub-channel(s) holding "
                f"{counted} member(s), expected {_MAX_SUB_CHANNELS} holding {_MEMBERS}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Six members batch-added to an elastic channel of two-member sub-channels fill three, and
    one-per-page ListSubChannels returns each exactly once, its last page carrying no NextToken.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-elastic-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    instance_arn = re.compile(rf"arn:aws:chime:{_REGION}:{ctx.account}:app-instance/[-a-z0-9]+")
    assert instance_arn.fullmatch(instance), (
        f"CreateAppInstance returned a {len(instance)}-character value that is not an AppInstance "
        f"ARN in this account and Region"
    )
    ctx.on_cleanup(_teardown(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                             "NotFoundException"))

    people = []
    for i in range(_MEMBERS + 1):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-e{i}-"),
            Name=f"elastic-{i}",
            ClientRequestToken=uuid.uuid4().hex,
        )["AppInstanceUserArn"]
        ctx.on_cleanup(_teardown(
            lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a),
            "NotFoundException"))
        people.append(arn)
    host, audience = people[0], people[1:]

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name="sim2real-elastic-room",
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=host,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
        ElasticChannelConfiguration={
            "MaximumSubChannels": _MAX_SUB_CHANNELS,
            "TargetMembershipsPerSubChannel": _PER_SUB_CHANNEL,
            "MinimumMembershipPercentage": 1,
        },
    )["ChannelArn"]
    assert re.fullmatch(rf"{re.escape(instance)}/channel/[-a-z0-9]+", channel), (
        f"CreateChannel returned a {len(channel)}-character value that is not a channel ARN "
        f"under the AppInstance"
    )
    ctx.on_cleanup(_teardown(
        lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=host),
        "NotFoundException"))

    batch = messaging.batch_create_channel_membership(
        ChannelArn=channel, MemberArns=audience, Type="DEFAULT", ChimeBearer=host
    )
    assert not batch.get("Errors"), f"the batch add reported errors: {batch['Errors']!r}"
    added = {m["Arn"] for m in batch["BatchChannelMemberships"]["Members"]}
    assert added == set(audience), (
        f"the batch add confirmed {len(added & set(audience))} of the {_MEMBERS} members"
    )

    whole = _balanced(messaging, channel, host)
    malformed = [s.get("SubChannelId") for s in whole
                 if not _SUB_CHANNEL_ID.fullmatch(str(s.get("SubChannelId", "")))]
    assert not malformed, f"SubChannelId values outside the documented shape: {malformed!r}"
    ids = {s["SubChannelId"] for s in whole}
    assert len(ids) == len(whole), f"one page listed a sub-channel twice: {whole!r}"
    assert all(s["MembershipCount"] <= _PER_SUB_CHANNEL for s in whole), (
        f"a sub-channel exceeded {_PER_SUB_CHANNEL} members: {whole!r}"
    )

    pages = _walk(messaging, channel, host, 1)
    assert [len(p) for p in pages] == [1] * len(whole), (
        f"one-per-page walk returned page sizes {[len(p) for p in pages]!r}, expected "
        f"{len(whole)} pages of one"
    )
    paged = [s["SubChannelId"] for page in pages for s in page]
    assert all(_SUB_CHANNEL_ID.fullmatch(i) for i in paged), (
        f"the paged walk returned SubChannelId values outside the documented shape: {paged!r}"
    )
    assert sorted(paged) == sorted(ids), (
        f"the paged walk named {len(paged)} sub-channel id(s), {len(set(paged) & ids)} of the "
        f"{len(ids)} the single page listed"
    )
    counts = {s["SubChannelId"]: s["MembershipCount"] for page in pages for s in page}
    assert counts == {s["SubChannelId"]: s["MembershipCount"] for s in whole}, (
        f"paged membership counts {sorted(counts.values())!r} differ from the single page's "
        f"{sorted(s['MembershipCount'] for s in whole)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
