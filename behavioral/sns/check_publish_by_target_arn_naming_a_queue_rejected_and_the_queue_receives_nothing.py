"""publish-by-target-arn-naming-a-queue-rejected-and-the-queue-receives-nothing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-by-target-arn-naming-a-queue-rejected-and-the-queue-receives-nothing"
GROUP = "publish-validation"
SERVICES = ["sns"]

_TAG = {"Key": "sim2real", "Value": "publish-target-arn-queue"}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _drain(sqs, url: str) -> list:
    """One short receive; deletes and returns the bodies it got."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    bodies = []
    for msg in got.get("Messages", []):
        bodies.append(msg["Body"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return bodies


def _arrival(ctx, sqs, url: str, wanted: str, budget_s: float = 90.0) -> float:
    """Seconds until ``wanted`` reaches the queue."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    start = time.monotonic()
    cap = max(10.0, min(budget_s, left - 60.0))
    seen: list = []
    while wanted not in seen:
        if time.monotonic() - start > cap:
            raise AssertionError(f"{wanted!r} never reached the queue; bodies seen: {seen!r}")
        seen.extend(_drain(sqs, url))
    return time.monotonic() - start


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Publish whose TargetArn names an SQS queue rather than a topic or endpoint is refused,
    and that queue receives nothing, though a TargetArn naming its topic reaches it.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-tgtq-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda a=topic_arn: sns.delete_topic(TopicArn=a), "NotFound"))
    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-tgtq-q-"), tags={_TAG["Key"]: _TAG["Value"]}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    statement = {
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true"},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    control = ctx.unique_name("sim2real-tgtq-control-")
    sns.publish(TargetArn=topic_arn, Message=control)
    latency = _arrival(ctx, sqs, url, control)

    refused = ctx.unique_name("sim2real-tgtq-refused-")
    got = _refusal(lambda: sns.publish(TargetArn=queue_arn, Message=refused))
    expected = ("InvalidParameter", "Invalid parameter: TargetArn")
    assert got == expected, f"Publish with a queue as TargetArn answered {got!r}, expected {expected!r}"

    window = max(10.0, 3.0 * latency)
    deadline = time.monotonic() + window
    late: list = []
    while time.monotonic() < deadline:
        late.extend(_drain(sqs, url))
    assert refused not in late, f"the refused body reached the queue anyway: {late!r}"

    sns.publish(TargetArn=topic_arn, Message=refused)
    _arrival(ctx, sqs, url, refused)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
