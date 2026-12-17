"""wildcard-complexity-over-100-points-across-fields-rejected-and-exactly-100-accepted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "wildcard-complexity-over-100-points-across-fields-rejected-and-exactly-100-accepted"
GROUP = "message-filtering"
SERVICES = ["sns"]


def _singles(stem: str, n: int) -> list[dict]:
    """``n`` one-wildcard patterns: 1 point each, so a field of them scores n * n."""
    return [{"wildcard": f"{stem}{i}-*"} for i in range(n)]


# Field complexity is (sum of pattern points) x (number of patterns), summed over fields.
_AT_100 = {"region": _singles("r", 10)}
_ONE_FIELD_121 = {"region": _singles("r", 11)}
_TWO_FIELDS_101 = {"region": _singles("r", 10), "zone": _singles("z", 1)}
# Two wildcards in a pattern score 3 points each: four such patterns are (4 x 6) x 4 = 96.
_MULTI_96 = {"region": [{"wildcard": f"m{i}-*-*"} for i in range(4)]}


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
    url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-wcx-q-"),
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
    """Wildcard complexity is summed across a policy's fields and capped at 100 points: 121 in
    one field and 100 + 1 over two fields are refused, while 96 and exactly 100 are accepted.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-wcx-t-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    url, queue_arn = _queue_for(ctx, sqs, topic_arn)

    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
        Attributes={"FilterPolicy": json.dumps(_MULTI_96)},
    )["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    def held() -> dict:
        attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
        return json.loads(attrs["FilterPolicy"])

    assert held() == _MULTI_96, f"the 96-point policy read back as {held()!r}"

    expected = ("InvalidParameter", "Invalid parameter: Wildcard complexity too high")
    for label, policy in (("121 points in one field", _ONE_FIELD_121),
                          ("100 + 1 points over two fields", _TWO_FIELDS_101)):
        got = _refusal(lambda p=policy: sns.set_subscription_attributes(
            SubscriptionArn=sub_arn, AttributeName="FilterPolicy", AttributeValue=json.dumps(p)))
        assert got == expected, f"{label}: expected {expected!r}, got {got!r}"
        assert held() == _MULTI_96, f"after refusing {label} the policy reads {held()!r}"

    sns.set_subscription_attributes(
        SubscriptionArn=sub_arn, AttributeName="FilterPolicy", AttributeValue=json.dumps(_AT_100))
    assert held() == _AT_100, f"the 100-point policy read back as {held()!r}"

    cases = {"hit": "r7-west", "miss-multi": "m2-a-b", "miss": "q7-west"}
    for text, value in cases.items():
        sns.publish(TopicArn=topic_arn, Message=text, MessageAttributes={
            "region": {"DataType": "String", "StringValue": value}})

    seen: list[str] = []
    started = time.monotonic()
    while "hit" not in seen and time.monotonic() < started + 60:
        seen.extend(_bodies(sqs, url))
    assert "hit" in seen, f"the value the 100-point policy admits never arrived; saw {seen!r}"
    # The withheld messages share the delivered one's path: hold for three times its latency.
    latency = time.monotonic() - started
    settle = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < settle:
        seen.extend(_bodies(sqs, url))
    assert sorted(seen) == ["hit"], (
        f"only the value the 100-point policy admits may arrive; the queue got {seen!r}")
    _assert_drained(sqs, url, "after the 100-point window")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
