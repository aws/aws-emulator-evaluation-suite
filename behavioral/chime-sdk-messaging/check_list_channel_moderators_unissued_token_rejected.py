"""list-channel-moderators-unissued-token-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-channel-moderators-unissued-token-rejected"
GROUP = "pagination"
SERVICES = ["chime-sdk-messaging"]

# Chime SDK messaging is region-pinned: it is not offered in every Region, and a channel lives
# in the Region of the AppInstance that owns it.
_REGION = "us-east-1"
_FORGED = "bm90LWEtdG9rZW4tdGhpcy1zZXJ2aWNlLWlzc3VlZA=="
# The service reads the leading two bytes of the decoded token as a schema id and names it.
_EXPECTED_MESSAGE = (
    "Pagination token exception in operation 'ListChannelModerators': "
    "invalid payload wrapping schema 28271"
)


def _delete_quietly_if_gone(undo):
    """Cleanup that re-raises every failure except NotFoundException."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return call


def _walk(page):
    """Every moderator ARN across the NextToken chain, in page order, at most 10 pages."""
    arns, token = [], None
    for _ in range(10):
        resp = page(token)
        arns.extend(m["Moderator"]["Arn"] for m in resp["ChannelModerators"])
        token = resp.get("NextToken")
        if not token:
            break
    return arns


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {resp!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ListChannelModerators refuses a NextToken it never issued with ValidationException, while
    the token it did issue for the same channel resumes the listing at the moderator not yet seen.
    """
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-modtok-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_delete_quietly_if_gone(lambda: identity.delete_app_instance(AppInstanceArn=instance)))

    people = []
    for label in ("host", "mod-a", "mod-b"):
        arn = identity.create_app_instance_user(
            AppInstanceArn=instance,
            AppInstanceUserId=ctx.unique_name(f"sim2real-{label}-"),
            Name=label,
            ClientRequestToken=uuid.uuid4().hex,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )["AppInstanceUserArn"]
        ctx.on_cleanup(
            _delete_quietly_if_gone(lambda a=arn: identity.delete_app_instance_user(AppInstanceUserArn=a))
        )
        people.append(arn)
    host, mods = people[0], people[1:]

    channel = messaging.create_channel(
        AppInstanceArn=instance, Name="moderated-room", Mode="RESTRICTED", Privacy="PRIVATE",
        ChimeBearer=host, ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(
        _delete_quietly_if_gone(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=host))
    )
    for mod in mods:
        messaging.create_channel_moderator(ChannelArn=channel, ChannelModeratorArn=mod, ChimeBearer=host)

    def page(token=None):
        kwargs = {"ChannelArn": channel, "ChimeBearer": host, "MaxResults": 1}
        if token is not None:
            kwargs["NextToken"] = token
        return messaging.list_channel_moderators(**kwargs)

    # The creator is listed as a moderator beside the two added; moderator writes may surface late,
    # so wait until a walk holds all three.
    deadline = time.monotonic() + 60
    while set(listed := _walk(page)) != set(people):
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the moderator listing never converged on the creator and the {len(mods)} moderators "
                f"added: it held {len(set(listed))} distinct, {len(set(listed) & set(people))} of them expected"
            )
        time.sleep(2)

    first = page()
    issued = first.get("NextToken")
    assert len(first["ChannelModerators"]) == 1 and issued, (
        f"a one-per-page read of a channel with {len(people)} moderators returned "
        f"{len(first['ChannelModerators'])} moderator(s) and token present={bool(issued)}"
    )

    got = _refusal(lambda: page(_FORGED))
    assert got == ("ValidationException", _EXPECTED_MESSAGE), (
        f"a NextToken the service never issued was answered with {got!r}"
    )

    # The issued token, on the identical request, still resumes the walk past the refusal.
    seen = [first["ChannelModerators"][0]["Moderator"]["Arn"]]
    token = issued
    for _ in range(10):
        resp = page(token)
        seen.extend(m["Moderator"]["Arn"] for m in resp["ChannelModerators"])
        token = resp.get("NextToken")
        if not token:
            break
    assert len(seen) == len(set(seen)), f"the walk repeated a moderator: {len(seen)} entries, {len(set(seen))} distinct"
    assert set(seen) == set(people), (
        f"the walk resumed from the issued token listed {len(set(seen))} distinct moderators, "
        f"{len(set(seen) & set(people))} of the {len(people)} expected"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
