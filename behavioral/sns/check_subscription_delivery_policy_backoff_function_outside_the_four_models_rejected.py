"""subscription-delivery-policy-backoff-function-outside-the-four-models-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-delivery-policy-backoff-function-outside-the-four-models-rejected"
GROUP = "subscription-rejected"
SERVICES = ["sns"]

_MODELS = ("arithmetic", "exponential", "geometric", "linear")
_REFUSAL = ("Invalid parameter: DeliveryPolicy: Invalid JSON member value "
            "[healthyRetryPolicy.backoffFunction]: the value [{}] is not a valid backoff function")


def _policy(backoff: str) -> str:
    return json.dumps({"healthyRetryPolicy": {
        "minDelayTarget": 5, "maxDelayTarget": 40, "numRetries": 6, "numNoDelayRetries": 1,
        "numMinDelayRetries": 1, "numMaxDelayRetries": 1, "backoffFunction": backoff,
    }})


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; a success raises with what it returned."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _drop(call, *gone_codes):
    """Cleanup running ``call``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _stored_backoff(sns, sub_arn):
    raw = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"].get("DeliveryPolicy")
    assert raw, f"the subscription carries no DeliveryPolicy: {raw!r}"
    return json.loads(raw)["healthyRetryPolicy"]["backoffFunction"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A subscription DeliveryPolicy takes each of the four backoff models (a capitalised name
    reads back in lower case); any other backoffFunction is refused InvalidParameter and
    stores nothing.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    topic_name = ctx.unique_name("sim2real-backoff-")
    topic_arn = sns.create_topic(
        Name=topic_name, Tags=[{"Key": "sim2real", "Value": topic_name}]
    )["TopicArn"]
    ctx.on_cleanup(_drop(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    # An sqs endpoint is confirmed at once; nothing is published, so no delivery is attempted.
    queue_arn = f"arn:aws:sqs:{ctx.region}:{ctx.account}:{ctx.unique_name('sim2real-backoff-q-')}"
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_drop(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    # Each documented model is accepted and is what a later read returns.
    for model in _MODELS:
        sns.set_subscription_attributes(
            SubscriptionArn=sub_arn, AttributeName="DeliveryPolicy", AttributeValue=_policy(model)
        )
        stored = _stored_backoff(sns, sub_arn)
        assert stored == model, f"after setting backoffFunction {model!r} the read returned {stored!r}"

    # An undocumented model is refused and the last accepted one stays.
    got = _refused(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="DeliveryPolicy", AttributeValue=_policy("quadratic")
    ))
    assert got == ("InvalidParameter", _REFUSAL.format("quadratic")), (
        f"backoffFunction 'quadratic' answered {got!r}"
    )
    stored = _stored_backoff(sns, sub_arn)
    assert stored == "linear", f"the refused policy replaced the stored model with {stored!r}"

    # A documented name in another letter case names its model and is stored in lower case.
    sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="DeliveryPolicy", AttributeValue=_policy("Exponential")
    )
    stored = _stored_backoff(sns, sub_arn)
    assert stored == "exponential", f"after setting 'Exponential' the read returned {stored!r}"

    # A near miss of a documented name is refused and leaves the stored model in place.
    got = _refused(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="DeliveryPolicy", AttributeValue=_policy("linears")
    ))
    assert got == ("InvalidParameter", _REFUSAL.format("linears")), (
        f"backoffFunction 'linears' answered {got!r}"
    )
    stored = _stored_backoff(sns, sub_arn)
    assert stored == "exponential", f"the refused policy replaced the stored model with {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
