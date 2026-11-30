"""number-attribute-numeric-equality-matches-every-spelling-of-the-value."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "number-attribute-numeric-equality-matches-every-spelling-of-the-value"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"price": [{"numeric": ["=", 301.5]}]}
# (attribute DataType, StringValue) -> whether `numeric =` must deliver it
_CASES = {
    ("Number", "301.5"): True,
    ("Number", "3.015e2"): True,
    ("Number", "301.50"): True,
    ("Number", "301.6"): False,
    ("String", "301.5"): False,
}


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _queue_for(ctx, sqs, label: str, topic_arn: str) -> tuple[str, str]:
    """A tagged queue that only this topic may send to."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-num-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _sub(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **attributes},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    return arn


def _send(sns, topic_arn: str, marker: str, data_type: str, value: str) -> None:
    sns.publish(TopicArn=topic_arn, Message=marker,
                MessageAttributes={"price": {"DataType": data_type, "StringValue": value}})


def _bodies(sqs, url: str) -> set[str]:
    """Long-poll once, delete what arrived and return the bodies."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    if got:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(n), "ReceiptHandle": m["ReceiptHandle"]} for n, m in enumerate(got)])
    return {m["Body"] for m in got}


def _until_live(sns, sqs, topic_arn: str, url: str, marker: str) -> None:
    """Send a matching warm-up until the filtered subscription has delivered one."""
    for _ in range(5):
        _send(sns, topic_arn, marker, "Number", "301.5")
        stop = time.monotonic() + 20
        while time.monotonic() < stop:
            if marker in _bodies(sqs, url):
                return
    raise AssertionError("no matching warm-up message reached the filtered queue")


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """`{"numeric": ["=", 301.5]}` delivers a Number attribute written 301.5, 3.015e2 or 301.50 and
    withholds Number 301.6 and a String attribute holding the same digits.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/numeric-value-matching.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/subscription-filter-policy-constraints.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-num-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _queue_for(ctx, sqs, "f", topic_arn)
    control_url, control_arn = _queue_for(ctx, sqs, "c", topic_arn)
    filtered_sub = _sub(ctx, sns, topic_arn, filtered_arn, {"FilterPolicy": json.dumps(_POLICY)})
    _sub(ctx, sns, topic_arn, control_arn, {})

    kept = json.loads(sns.get_subscription_attributes(
        SubscriptionArn=filtered_sub)["Attributes"]["FilterPolicy"])
    assert kept == _POLICY, f"the subscription kept FilterPolicy {kept!r}, expected {_POLICY!r}"

    _until_live(sns, sqs, topic_arn, filtered_url, ctx.unique_name("warm-"))

    sent = {ctx.unique_name("p-"): case for case in _CASES}
    wanted = {m for m, case in sent.items() if _CASES[case]}
    t0 = time.monotonic()
    for marker, (data_type, value) in sent.items():
        _send(sns, topic_arn, marker, data_type, value)

    on_control: set[str] = set()
    on_filtered: set[str] = set()
    while on_control != set(sent) or not wanted <= on_filtered:
        if time.monotonic() - t0 > 120:
            raise AssertionError(
                f"after 120 s: control {len(on_control)}/{len(sent)}, filtered "
                f"{len(on_filtered & wanted)}/{len(wanted)} of the matching messages")
        on_control |= _bodies(sqs, control_url) & set(sent)
        on_filtered |= _bodies(sqs, filtered_url) & set(sent)
    took = time.monotonic() - t0

    # Keep reading for three times the control latency, so a late non-matching delivery is caught.
    until = time.monotonic() + max(10.0, 3 * took)
    while time.monotonic() < until:
        on_filtered |= _bodies(sqs, filtered_url) & set(sent)

    got = sorted(sent[m] for m in on_filtered)
    want = sorted(case for case, ok in _CASES.items() if ok)
    assert got == want, f"numeric = 301.5 delivered {got!r}; expected exactly {want!r}"
    assert on_control == set(sent), (
        f"the unfiltered subscription received {len(on_control)} of {len(sent)} messages")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
