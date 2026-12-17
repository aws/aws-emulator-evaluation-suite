"""redrive-policy-without-a-dead-letter-target-rejected-and-the-prior-queue-kept."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redrive-policy-without-a-dead-letter-target-rejected-and-the-prior-queue-kept"
GROUP = "dead-letter"
SERVICES = ["sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "behavioral"}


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
    """(Error.Code, Error.Message) of the refusal ``fn`` must raise; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _make_queue(ctx, sqs, name: str) -> str:
    """A tagged standard queue whose delete is registered; returns its ARN."""
    url = sqs.create_queue(QueueName=name, tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    return sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]


def _redrive(sns, sub_arn: str):
    """The subscription's RedrivePolicy, parsed, or None when it has none."""
    raw = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"].get(
        "RedrivePolicy")
    return json.loads(raw) if raw else None


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RedrivePolicy with no deadLetterTargetArn is refused on a live SQS subscription, which keeps
    its dead-letter queue; moving the policy to a second queue is accepted and reads back.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-configure-dead-letter-queue.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    target_arn = _make_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-nodlt-q-"))
    first_dlq = _make_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-nodlt-a-"))
    second_dlq = _make_queue(ctx, sqs, ctx.unique_name("sim2real-xsvc-nodlt-b-"))
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-nodlt-t-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=target_arn, ReturnSubscriptionArn=True,
        Attributes={"RedrivePolicy": json.dumps({"deadLetterTargetArn": first_dlq})},
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    assert _redrive(sns, sub_arn) == {"deadLetterTargetArn": first_dlq}, (
        f"expected the new subscription to hold its first dead-letter queue, got "
        f"{_redrive(sns, sub_arn)!r}"
    )

    expected = (
        "InvalidParameter", "Invalid parameter: RedrivePolicy: Missing deadLetterTargetArn attribute")
    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="RedrivePolicy", AttributeValue="{}"))
    assert got == expected, (
        f"expected an empty RedrivePolicy to be refused with {expected!r}, got {got!r}"
    )
    assert _redrive(sns, sub_arn) == {"deadLetterTargetArn": first_dlq}, (
        f"expected the refused update to keep the first dead-letter queue, got "
        f"{_redrive(sns, sub_arn)!r}"
    )

    sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="RedrivePolicy",
        AttributeValue=json.dumps({"deadLetterTargetArn": second_dlq}))
    assert _redrive(sns, sub_arn) == {"deadLetterTargetArn": second_dlq}, (
        f"expected the accepted update to name the second dead-letter queue, got "
        f"{_redrive(sns, sub_arn)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
