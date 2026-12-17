"""explicit-maximum-message-size-262144-bounds-publish-like-the-unset-default-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "explicit-maximum-message-size-262144-bounds-publish-like-the-unset-default-rejected"
GROUP = "message-size"
SERVICES = ["sns"]

_DEFAULT_LIMIT = 262144
_LOWERED = 2048
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the publish was expected to be refused, but it returned {got!r}")


def _topic(ctx, sns, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    return arn


def _attributes(sns, arn: str) -> dict:
    return sns.get_topic_attributes(TopicArn=arn)["Attributes"]


def _boundary(sns, arn: str, limit: int, label: str) -> None:
    """A body of exactly ``limit`` bytes is accepted and one byte more is refused."""
    at_limit = sns.publish(TopicArn=arn, Message="m" * limit)
    assert _UUID.fullmatch(at_limit.get("MessageId", "")), (
        f"{label}: a {limit}-byte publish must be accepted with a UUID MessageId, got "
        f"{at_limit.get('MessageId')!r}"
    )
    got = _refusal(lambda: sns.publish(TopicArn=arn, Message="m" * (limit + 1)))
    assert got == ("InvalidParameter", "Invalid parameter: Message too long"), (
        f"{label}: a {limit + 1}-byte publish must be refused InvalidParameter "
        f"'Invalid parameter: Message too long', got {got!r}"
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A topic reporting no MaximumMessageSize bounds Publish at 262144 bytes, and a topic set to
    262144 explicitly (after a lower value) reports it and draws the same boundary and refusal.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/large-message-payloads.html
    """
    sns = ctx.client("sns")
    unset = _topic(ctx, sns, "sim2real-sns-maxdef-unset-")
    explicit = _topic(ctx, sns, "sim2real-sns-maxdef-set-")

    base = _attributes(sns, unset)
    assert "MaximumMessageSize" not in base, (
        f"a topic never given MaximumMessageSize must not report one, got "
        f"{base.get('MaximumMessageSize')!r}"
    )
    _boundary(sns, unset, _DEFAULT_LIMIT, "unset topic")

    sns.set_topic_attributes(
        TopicArn=explicit, AttributeName="MaximumMessageSize", AttributeValue=str(_LOWERED)
    )
    _boundary(sns, explicit, _LOWERED, "topic lowered to 2048")

    sns.set_topic_attributes(
        TopicArn=explicit, AttributeName="MaximumMessageSize", AttributeValue=str(_DEFAULT_LIMIT)
    )
    after = _attributes(sns, explicit)
    assert after.get("MaximumMessageSize") == str(_DEFAULT_LIMIT), (
        f"a topic set to {_DEFAULT_LIMIT} must report it, got {after.get('MaximumMessageSize')!r}"
    )
    _boundary(sns, explicit, _DEFAULT_LIMIT, "topic set to 262144")

    still = _attributes(sns, unset)
    assert "MaximumMessageSize" not in still, (
        f"publishing must not materialise MaximumMessageSize on the unset topic, got "
        f"{still.get('MaximumMessageSize')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
