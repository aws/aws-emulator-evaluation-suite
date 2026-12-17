"""wildcard-pattern-with-four-wildcards-rejected-and-the-three-wildcard-policy-keeps-filtering."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-pattern-with-four-wildcards-rejected-and-the-three-wildcard-policy-keeps-filtering"
GROUP = "message-filtering"
SERVICES = ["sns"]

_THREE = {"artifact": [{"wildcard": "build-*-arm*-r*.zip"}]}
_FOUR = {"artifact": [{"wildcard": "build-*-arm*-r*.z*p"}]}


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _queue_for(ctx, sqs, topic_arn: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-wc4-q-"),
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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A filter pattern with four wildcards is refused while three are accepted, and the refusal
    leaves the subscription's three-wildcard policy in force, deciding which messages arrive.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-wc4-t-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url, queue_arn = _queue_for(ctx, sqs, topic_arn)

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"FilterPolicy": json.dumps(_THREE), "RawMessageDelivery": "false"},
    )["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    held = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert json.loads(held["FilterPolicy"]) == _THREE, (
        f"the three-wildcard policy read back as {held.get('FilterPolicy')!r}")

    got = _refusal(lambda: sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="FilterPolicy", AttributeValue=json.dumps(_FOUR)))
    expected = ("InvalidParameter",
                "Invalid parameter: Wildcard complexity too high: pattern exceeds maximum allowed "
                "wildcards")
    assert got == expected, f"a four-wildcard pattern: expected {expected!r}, got {got!r}"

    held = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert json.loads(held["FilterPolicy"]) == _THREE, (
        f"after the refusal the policy reads {held.get('FilterPolicy')!r}, not the prior one")

    # Each publish is tagged with its own text so arrivals can be told apart.
    cases = {
        "match-three": "build-7-arm64-rc1.zip",
        "match-four-only": "build-7-arm64-rc1.zap",
        "no-match": "build-7-x86-rc1.zip",
    }
    for text, value in cases.items():
        sns.publish(TopicArn=topic_arn, Message=text, MessageAttributes={
            "artifact": {"DataType": "String", "StringValue": value}})

    seen: list[str] = []
    started = time.monotonic()
    while "match-three" not in seen and time.monotonic() < started + 60:
        seen.extend(_bodies(sqs, url))
    assert "match-three" in seen, f"the value matching the held policy never arrived; saw {seen!r}"
    # The withheld messages share the delivered one's path: hold for three times its latency.
    latency = time.monotonic() - started
    settle = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < settle:
        seen.extend(_bodies(sqs, url))
    assert sorted(seen) == ["match-three"], (
        f"only the value matching the three-wildcard policy may arrive; the queue got {seen!r}")
    _assert_drained(sqs, url, "after the three-wildcard window")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
