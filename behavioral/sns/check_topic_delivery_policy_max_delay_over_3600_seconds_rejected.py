"""topic-delivery-policy-max-delay-over-3600-seconds-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-delivery-policy-max-delay-over-3600-seconds-rejected"
GROUP = "delivery-policy"
SERVICES = ["sns"]

_CEILING_S = 3600


def _document(max_delay: int) -> str:
    """A topic HTTP delivery policy with one retry whose backoff tops out at max_delay seconds."""
    retry = {
        "minDelayTarget": 1,
        "maxDelayTarget": max_delay,
        "numRetries": 1,
        "numNoDelayRetries": 0,
        "numMinDelayRetries": 0,
        "numMaxDelayRetries": 0,
        "backoffFunction": "linear",
    }
    return json.dumps({"http": {"defaultHealthyRetryPolicy": retry}})


def _refused(call) -> tuple[str, str]:
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"SetTopicAttributes accepted a policy it must refuse: {resp!r}")


def _max_delay(sns, arn: str, attribute: str):
    raw = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get(attribute) or "{}"
    return json.loads(raw).get("http", {}).get("defaultHealthyRetryPolicy", {}).get("maxDelayTarget")


def _await_max_delay(sns, arn: str, attribute: str, want: int, ctx) -> None:
    """Read ``attribute`` until its maxDelayTarget is ``want``; raise if it never gets there."""
    left = ctx.time_left()
    cap = 60.0 if left is None else max(5.0, min(60.0, left - 30.0))
    deadline = time.monotonic() + cap
    seen = _max_delay(sns, arn, attribute)
    while seen != want:
        if time.monotonic() >= deadline:
            raise AssertionError(f"{attribute} maxDelayTarget stayed {seen!r}, expected {want}")
        time.sleep(1.0)
        seen = _max_delay(sns, arn, attribute)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A topic DeliveryPolicy maxDelayTarget of 3601 seconds is refused with InvalidParameter and
    the stored policy keeps its prior value; exactly 3600 seconds is accepted.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-sns-maxdelay-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["TopicArn"]
    ctx.on_cleanup(lambda a=arn: sns.delete_topic(TopicArn=a))

    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_document(_CEILING_S)
    )
    _await_max_delay(sns, arn, "DeliveryPolicy", _CEILING_S, ctx)
    _await_max_delay(sns, arn, "EffectiveDeliveryPolicy", _CEILING_S, ctx)

    over = _CEILING_S + 1
    code, message = _refused(lambda: sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_document(over)
    ))
    assert code == "InvalidParameter", f"maxDelayTarget {over} was refused with {code!r}: {message!r}"
    assert message == (
        "Invalid parameter: DeliveryPolicy: http.defaultHealthyRetryPolicy.maxDelayTarget must be "
        f"less than or equal to {_CEILING_S}"
    ), f"unexpected message for maxDelayTarget {over}: {message!r}"

    stored = _max_delay(sns, arn, "DeliveryPolicy")
    effective = _max_delay(sns, arn, "EffectiveDeliveryPolicy")
    assert (stored, effective) == (_CEILING_S, _CEILING_S), (
        f"after the refusal the stored and effective maxDelayTarget read {(stored, effective)!r}, "
        f"expected both to remain {_CEILING_S}"
    )

    sns.set_topic_attributes(
        TopicArn=arn, AttributeName="DeliveryPolicy", AttributeValue=_document(_CEILING_S - 1)
    )
    _await_max_delay(sns, arn, "EffectiveDeliveryPolicy", _CEILING_S - 1, ctx)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
