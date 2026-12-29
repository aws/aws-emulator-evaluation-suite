"""topic-delivery-policy-retry-time-over-3600-seconds-rejected-while-3600-is-stored."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-delivery-policy-retry-time-over-3600-seconds-rejected-while-3600-is-stored"
GROUP = "delivery-policy"
SERVICES = ["sns"]

_PREFIX = "Invalid parameter: DeliveryPolicy: http.defaultHealthyRetryPolicy"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises with what it returned."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _retry_policy(**fields) -> str:
    return json.dumps({"http": {"defaultHealthyRetryPolicy": fields}})


def _stored_retry_policy(sns, topic_arn: str) -> dict:
    """The healthy retry policy the topic's stored DeliveryPolicy holds."""
    raw = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"].get("DeliveryPolicy")
    assert raw, f"the topic reports no DeliveryPolicy: {raw!r}"
    return json.loads(raw)["http"]["defaultHealthyRetryPolicy"]


def _new_topic(ctx, sns) -> str:
    name = ctx.unique_name("sim2real-behav-sns-retrytime-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.delete_topic(TopicArn=a), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(name)}", arn
    ), f"CreateTopic returned {arn!r}, not an ARN for topic {name!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic HTTP retry policy whose retries add up to 3600 s is stored, and one 100 s retry more
    is refused for its total retry time while the stored policy stays as it was.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    topic = _new_topic(ctx, sns)
    delay = 100
    at_limit = {"minDelayTarget": delay, "maxDelayTarget": delay, "numRetries": 36,
                "numMinDelayRetries": 36}
    sns.set_topic_attributes(TopicArn=topic, AttributeName="DeliveryPolicy",
                             AttributeValue=_retry_policy(**at_limit))
    stored = _stored_retry_policy(sns, topic)
    assert stored == at_limit, f"36 retries of {delay} s were stored as {stored!r}"

    over = dict(at_limit, numRetries=37, numMinDelayRetries=37)
    got = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=topic, AttributeName="DeliveryPolicy", AttributeValue=_retry_policy(**over)))
    assert got == ("InvalidParameter",
                   f"{_PREFIX}: Total policy retry time cannot be greater than 3600 seconds"), (
        f"37 retries of {delay} s were refused with {got!r}"
    )
    stored = _stored_retry_policy(sns, topic)
    assert stored == at_limit, f"after the refused update the topic holds {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
