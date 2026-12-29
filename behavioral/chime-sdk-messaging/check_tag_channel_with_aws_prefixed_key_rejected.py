"""tag-channel-with-aws-prefixed-key-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-channel-with-aws-prefixed-key-rejected"
GROUP = "tagging"
SERVICES = ["chime-sdk-messaging"]

# The messaging API is offered only in us-east-1 and eu-central-1, and a channel is reachable only
# through the Region of the AppInstance holding it, so the Region belongs to the service.
_REGION = "us-east-1"


def _undo(fn, *gone: str):
    """Cleanup that calls ``fn`` and re-raises every error except the resource's not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _until(read, ok, what, budget_s):
    """Re-read until ``ok`` accepts the value; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResource refuses a tag key in the reserved aws: namespace and applies none of the request's
    tags, while the same request with an unreserved key is applied."""
    identity = ctx.client("chime-sdk-identity", region=_REGION)
    messaging = ctx.client("chime-sdk-messaging", region=_REGION)
    left = ctx.time_left()
    budget = 60.0 if left is None else max(10.0, min(60.0, left - 60.0))

    instance = identity.create_app_instance(
        Name=ctx.unique_name("sim2real-awskey-"),
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance(AppInstanceArn=instance),
                         "NotFoundException"))

    owner = identity.create_app_instance_user(
        AppInstanceArn=instance,
        AppInstanceUserId=ctx.unique_name("sim2real-keyowner-"),
        Name="key-owner",
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["AppInstanceUserArn"]
    ctx.on_cleanup(_undo(lambda: identity.delete_app_instance_user(AppInstanceUserArn=owner),
                         "NotFoundException"))

    channel = messaging.create_channel(
        AppInstanceArn=instance,
        Name=ctx.unique_name("sim2real-awskey-ch-"),
        Mode="RESTRICTED",
        Privacy="PRIVATE",
        ChimeBearer=owner,
        ClientRequestToken=uuid.uuid4().hex,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ChannelArn"]
    ctx.on_cleanup(_undo(lambda: messaging.delete_channel(ChannelArn=channel, ChimeBearer=owner),
                         "NotFoundException"))
    assert channel.startswith(f"{instance}/channel/"), (
        f"CreateChannel returned an ARN outside its AppInstance: {channel!r}"
    )

    def read():
        return {t["Key"]: t["Value"] for t in
                messaging.list_tags_for_resource(ResourceARN=channel)["Tags"]}

    base = {"sim2real": CHECK}
    _until(read, lambda t: t == base, "the creation tag was never listed alone", budget)

    got = _refusal(lambda: messaging.tag_resource(ResourceARN=channel, Tags=[
        {"Key": "aws:reserved", "Value": "one"},
        {"Key": "colour", "Value": "teal"},
    ]))
    assert got == ("BadRequestException", "Tag keys cannot contain system tags starting with aws:"), (
        f"tagging with an aws: key got {got!r}"
    )
    unchanged = read()
    assert unchanged == base, (
        f"the refused request still changed the tags to {unchanged!r}, expected {base!r}"
    )

    messaging.tag_resource(ResourceARN=channel, Tags=[
        {"Key": "awsx:reserved", "Value": "one"},
        {"Key": "colour", "Value": "teal"},
    ])
    applied = {"sim2real": CHECK, "awsx:reserved": "one", "colour": "teal"}
    after = _until(read, lambda t: t == applied,
                   "the request with an unreserved key was never applied", budget)
    assert after["colour"] == "teal", f"the accepted request left tags {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
