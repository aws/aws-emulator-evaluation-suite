"""anything-but-wildcard-filter-withholds-matching-values-and-messages-without-the-attribute."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "anything-but-wildcard-filter-withholds-matching-values-and-messages-without-the-attribute"
GROUP = "message-filtering"
SERVICES = ["sns"]

_POLICY = {"host": [{"anything-but": {"wildcard": "*.staging.example.com"}}]}


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _queue_for(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-abw-q-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda: sqs.delete_queue(QueueUrl=url),
                            "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _bodies(sqs, url: str) -> list[str]:
    out = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    found = []
    for m in out.get("Messages", []):
        found.append(json.loads(m["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return found


def _assert_drained(sqs, url: str, label: str) -> None:
    """A final receive finds nothing and the queue counts no visible, in-flight or delayed message."""
    left = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    late = [json.loads(m["Body"])["Message"] for m in left.get("Messages", [])]
    assert late == [], f"{label}: a final receive still found {late!r}"
    names = ["ApproximateNumberOfMessages", "ApproximateNumberOfMessagesNotVisible",
             "ApproximateNumberOfMessagesDelayed"]
    counts = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=names)["Attributes"]
    assert {n: counts.get(n) for n in names} == {n: "0" for n in names}, (
        f"{label}: the queue still counts messages {counts!r}")


@tags("axis:negative-delivery", "cap:c7", "concern:eventing", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An anything-but wildcard policy delivers values the pattern does not match, including a
    near miss without the leading label, and withholds matches and messages lacking the key.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-abw-t-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    filtered_url, filtered_arn = _queue_for(ctx, sqs, topic_arn)
    control_url, control_arn = _queue_for(ctx, sqs, topic_arn)

    for endpoint, attrs in ((filtered_arn, {"FilterPolicy": json.dumps(_POLICY)}),
                            (control_arn, {})):
        sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=endpoint,
                            ReturnSubscriptionArn=True, Attributes=attrs)["SubscriptionArn"]
        ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))

    published = {
        "deep-match": "api.eu.staging.example.com",
        "match": "api.staging.example.com",
        "no-leading-label": "staging.example.com",
        "other-env": "api.prod.example.com",
        "absent": None,
    }
    for text, host in published.items():
        attrs = {} if host is None else {"host": {"DataType": "String", "StringValue": host}}
        sns.publish(TopicArn=topic_arn, Message=text, MessageAttributes=attrs)

    # The unfiltered twin receives every publish; its latency bounds the filtered wait.
    control: list[str] = []
    started = time.monotonic()
    while len(control) < len(published) and time.monotonic() < started + 90:
        control.extend(_bodies(sqs, control_url))
    assert sorted(control) == sorted(published), (
        f"the unfiltered subscription got {sorted(control)!r}, expected {sorted(published)!r}")
    latency = time.monotonic() - started

    want = ["no-leading-label", "other-env"]
    seen: list[str] = []
    settle = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < settle or (sorted(seen) != want and time.monotonic() < settle + 30):
        seen.extend(_bodies(sqs, filtered_url))
    assert sorted(seen) == want, (
        f"the anything-but wildcard subscription got {sorted(seen)!r}, expected {want!r}")
    _assert_drained(sqs, filtered_url, "the anything-but wildcard subscription")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
