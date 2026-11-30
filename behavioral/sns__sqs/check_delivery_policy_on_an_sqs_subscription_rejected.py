"""delivery-policy-on-an-sqs-subscription-rejected."""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delivery-policy-on-an-sqs-subscription-rejected"

GROUP = "subscription-rejected"

SERVICES = ["sns", "sqs"]

_VALID = {"healthyRetryPolicy": {"minDelayTarget": 20, "maxDelayTarget": 20, "numRetries": 3,
                                  "numMaxDelayRetries": 0, "numNoDelayRetries": 0,
                                  "numMinDelayRetries": 0, "backoffFunction": "linear"}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SQS subscription's DeliveryPolicy is schema-validated the same way a topic's HTTP one is:
    a retry count above the documented maximum of 100 is refused InvalidParameter and stores nothing,
    even though SQS delivery never consults retries; a legal value is still accepted afterward.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-delivery-retries.html
    """
    sns = ctx.client("sns")
    topic = _make_topic(ctx)
    sub = _subscribe(ctx, topic, _make_queue(ctx)["arn"])

    # Positive control: a well-formed retry policy is accepted and stored.
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="DeliveryPolicy",
                                    AttributeValue=json.dumps(_VALID))
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(attrs["DeliveryPolicy"])["healthyRetryPolicy"]["numRetries"] == 3, (
        f"the control DeliveryPolicy did not round-trip: {attrs.get('DeliveryPolicy')!r}"
    )

    # Break exactly one thing: numRetries above the documented maximum of 100.
    bad = json.loads(json.dumps(_VALID))
    bad["healthyRetryPolicy"]["numRetries"] = 200
    code, msg = _error(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub, AttributeName="DeliveryPolicy", AttributeValue=json.dumps(bad)))
    assert code == "InvalidParameter", (
        f"an out-of-range retry count on an sqs subscription answered {code!r}: {msg!r}"
    )
    assert msg == (
        "Invalid parameter: DeliveryPolicy: healthyRetryPolicy.numRetries must be less than or equal to 100"
    ), (
        f"the refusal's message was {msg!r}"
    )

    # Effect absent: the rejected write left the control policy exactly as it was.
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(attrs["DeliveryPolicy"])["healthyRetryPolicy"]["numRetries"] == 3, (
        f"the refused write must store nothing, the subscription reads DeliveryPolicy="
        f"{attrs.get('DeliveryPolicy')!r}"
    )

    # A different legal value is still accepted on the same subscription afterward.
    good = json.loads(json.dumps(_VALID))
    good["healthyRetryPolicy"]["numRetries"] = 5
    sns.set_subscription_attributes(SubscriptionArn=sub, AttributeName="DeliveryPolicy",
                                    AttributeValue=json.dumps(good))
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert json.loads(attrs["DeliveryPolicy"])["healthyRetryPolicy"]["numRetries"] == 5, (
        f"a legal DeliveryPolicy update after the rejection should still take effect, got "
        f"{attrs.get('DeliveryPolicy')!r}"
    )


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded; real AWS refuses it: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_topic(ctx) -> str:
    """A topic under ctx.unique_name, deleted on cleanup. Returns its ARN."""
    sns = ctx.client("sns")
    arn = sns.create_topic(Name=ctx.unique_name("sim2real-scn-subtopic-"),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=arn), "NotFound"))
    return arn


def _make_queue(ctx, *, allow_topic=None) -> dict:
    """A queue under ctx.unique_name, deleted on cleanup. Returns {"url", "arn", "name"}.

    With ``allow_topic`` the queue policy grants sns.amazonaws.com SendMessage scoped to that topic.
    """
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-scn-subq-")
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    if allow_topic:
        sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": allow_topic}},
            }],
        })})
    return {"url": url, "arn": arn, "name": name}


def _subscribe(ctx, topic_arn: str, endpoint: str, **attributes) -> str:
    """Subscribe an SQS endpoint and register the unsubscribe. Returns the SubscriptionArn."""
    sns = ctx.client("sns")
    kw = {"Attributes": attributes} if attributes else {}
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=endpoint,
                        ReturnSubscriptionArn=True, **kw)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=arn), "NotFound"))
    return arn


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
