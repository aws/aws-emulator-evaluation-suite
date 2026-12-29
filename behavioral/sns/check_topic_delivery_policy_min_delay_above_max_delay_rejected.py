"""topic-delivery-policy-min-delay-above-max-delay-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-delivery-policy-min-delay-above-max-delay-rejected"
GROUP = "delivery-policy"
SERVICES = ["sns"]


def _policy(min_delay: int, max_delay: int) -> dict:
    """A topic-level HTTP delivery policy whose backoff phase spans min_delay..max_delay seconds."""
    return {
        "http": {
            "defaultHealthyRetryPolicy": {
                "minDelayTarget": min_delay,
                "maxDelayTarget": max_delay,
                "numRetries": 4,
                "numNoDelayRetries": 0,
                "numMinDelayRetries": 0,
                "numMaxDelayRetries": 0,
                "backoffFunction": "linear",
            },
            "disableSubscriptionOverrides": False,
        }
    }


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an accepted call raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the delivery policy was accepted although it should be refused: {out!r}")


def _retry_policy(sns, arn: str, attribute: str) -> dict:
    raw = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get(attribute)
    assert raw, f"topic attribute {attribute} is missing or empty: {raw!r}"
    return json.loads(raw)["http"]["defaultHealthyRetryPolicy"]


def _until_delays(sns, arn: str, attribute: str, want: tuple[int, int], ctx) -> dict:
    """Poll the topic until ``attribute`` carries the (min, max) delay pair ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 30.0)))
    while True:
        got = _retry_policy(sns, arn, attribute)
        if (got.get("minDelayTarget"), got.get("maxDelayTarget")) == want:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"{attribute} never showed delays {want!r}; last read {got!r}")
        time.sleep(1.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic DeliveryPolicy whose minDelayTarget exceeds its maxDelayTarget is refused with
    InvalidParameter and leaves the stored policy as it was; equal delays are accepted.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    name = ctx.unique_name("sim2real-sns-mindelay-")
    arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda a=arn: sns.delete_topic(TopicArn=a))

    # Legal neighbour: the minimum delay may equal the maximum.
    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=json.dumps(_policy(15, 15))
    )
    _until_delays(sns, arn, "DeliveryPolicy", (15, 15), ctx)
    _until_delays(sns, arn, "EffectiveDeliveryPolicy", (15, 15), ctx)

    code, message = _refusal(lambda: sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=json.dumps(_policy(16, 15))
    ))
    assert (code, message) == (
        "InvalidParameter",
        "Invalid parameter: DeliveryPolicy: http.defaultHealthyRetryPolicy.maxDelayTarget must be "
        "greater than or equal to minDelayTarget",
    ), f"minDelayTarget 16 over maxDelayTarget 15 was refused as {code!r}: {message!r}"

    stored = _retry_policy(sns, arn, "DeliveryPolicy")
    effective = _retry_policy(sns, arn, "EffectiveDeliveryPolicy")
    assert (stored["minDelayTarget"], stored["maxDelayTarget"]) == (15, 15), (
        f"the refused policy changed the stored DeliveryPolicy: {stored!r}"
    )
    assert (effective["minDelayTarget"], effective["maxDelayTarget"]) == (15, 15), (
        f"the refused policy changed the EffectiveDeliveryPolicy: {effective!r}"
    )

    # The same raise succeeds once the maximum moves with it.
    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=json.dumps(_policy(16, 16))
    )
    final = _until_delays(sns, arn, "EffectiveDeliveryPolicy", (16, 16), ctx)
    assert final["numRetries"] == 4, f"the accepted policy lost its numRetries: {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
