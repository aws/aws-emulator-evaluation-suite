"""topic-throttle-policy-zero-receives-per-second-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-throttle-policy-zero-receives-per-second-rejected"
GROUP = "delivery-policy"
SERVICES = ["sns"]


def _with_rate(rate: int) -> str:
    """Topic delivery policy JSON that throttles HTTP/S deliveries to ``rate`` per second."""
    return json.dumps({
        "http": {
            "defaultHealthyRetryPolicy": {"minDelayTarget": 5, "maxDelayTarget": 5, "numRetries": 2},
            "defaultThrottlePolicy": {"maxReceivesPerSecond": rate},
        }
    })


def _throttle(sns, arn: str, attribute: str):
    raw = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get(attribute) or "{}"
    return json.loads(raw).get("http", {}).get("defaultThrottlePolicy", {}).get("maxReceivesPerSecond")


def _wait_rate(sns, arn: str, attribute: str, rate: int, ctx) -> None:
    left = ctx.time_left()
    limit = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    end = time.monotonic() + limit
    got = _throttle(sns, arn, attribute)
    while got != rate:
        if time.monotonic() > end:
            raise AssertionError(f"{attribute} maxReceivesPerSecond read {got!r}, expected {rate}")
        time.sleep(1.0)
        got = _throttle(sns, arn, attribute)


def _refusal_of(call) -> tuple[str, str]:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a throttle policy that must be refused was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic throttle policy with maxReceivesPerSecond 0 is refused with InvalidParameter and
    the stored rate is kept; the documented minimum of 1 is accepted.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-throttle-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(lambda a=arn: sns.delete_topic(TopicArn=a))

    sns.set_topic_attributes(TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_with_rate(1))
    _wait_rate(sns, arn, "DeliveryPolicy", 1, ctx)
    _wait_rate(sns, arn, "EffectiveDeliveryPolicy", 1, ctx)

    code, message = _refusal_of(lambda: sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_with_rate(0)
    ))
    assert (code, message) == (
        "InvalidParameter",
        "Invalid parameter: DeliveryPolicy: http.defaultThrottlePolicy.maxReceivesPerSecond must be "
        ">= 1",
    ), f"maxReceivesPerSecond 0 was refused as {code!r}: {message!r}"

    kept = (_throttle(sns, arn, "DeliveryPolicy"), _throttle(sns, arn, "EffectiveDeliveryPolicy"))
    assert kept == (1, 1), f"the refused rate changed the topic's throttle policy: {kept!r}"

    sns.set_topic_attributes(TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_with_rate(7))
    _wait_rate(sns, arn, "EffectiveDeliveryPolicy", 7, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
