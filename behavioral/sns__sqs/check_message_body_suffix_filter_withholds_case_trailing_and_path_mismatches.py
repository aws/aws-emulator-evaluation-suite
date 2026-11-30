"""message-body-suffix-filter-withholds-case-trailing-and-path-mismatches."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-suffix-filter-withholds-case-trailing-and-path-mismatches"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"file": {"name": [{"suffix": ".png"}]}}
# label -> (payload fields beside the id, whether the suffix filter must deliver it)
_BODIES = {
    "plain-match": ({"file": {"name": "cat.png"}}, True),
    "bare-suffix": ({"file": {"name": ".png"}}, True),
    "array-one-matches": ({"file": {"name": ["notes.txt", "dog.png"]}}, True),
    "upper-case": ({"file": {"name": "cat.PNG"}}, False),
    "trailing-text": ({"file": {"name": "cat.png.bak"}}, False),
    "wrong-path": ({"name": "cat.png"}, False),
}


def _teardown(undo, *not_found: str):
    """Call ``undo``; a listed not-found code means already deleted, any other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return call


def _make_queue(ctx, sqs, role: str, topic_arn: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-sfx-{role}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    doc = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(doc)})
    return url, arn


def _attach(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **attributes},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return sub


def _ids(sqs, url: str) -> set[str]:
    """One long poll: delete every message received and return the ids their JSON bodies carry."""
    batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    if batch:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(k), "ReceiptHandle": m["ReceiptHandle"]} for k, m in enumerate(batch)])
    return {json.loads(m["Body"])["id"] for m in batch}


def _await_live(sns, sqs, topic_arn: str, url: str, marker: str) -> None:
    """Publish a matching body until the filtered queue has one, so the subscription is live."""
    for _ in range(5):
        sns.publish(TopicArn=topic_arn,
                    Message=json.dumps({"id": marker, "file": {"name": "warm.png"}}))
        limit = time.monotonic() + 20
        while time.monotonic() < limit:
            if marker in _ids(sqs, url):
                return
    raise AssertionError("the filtered subscription never delivered the matching warm-up body")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under scope MessageBody, `file.name` `{"suffix": ".png"}` delivers a name ending .png (the
    bare suffix, one array element) and withholds .PNG, text after .png and the key elsewhere.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-message-filtering-scope.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-sfx-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _make_queue(ctx, sqs, "f", topic_arn)
    control_url, control_arn = _make_queue(ctx, sqs, "c", topic_arn)
    sub = _attach(ctx, sns, topic_arn, filtered_arn,
                  {"FilterPolicy": json.dumps(_POLICY), "FilterPolicyScope": "MessageBody"})
    _attach(ctx, sns, topic_arn, control_arn, {})

    read = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert read["FilterPolicyScope"] == "MessageBody", (
        f"the subscription reported scope {read['FilterPolicyScope']!r}, expected 'MessageBody'")
    assert json.loads(read["FilterPolicy"]) == _POLICY, (
        f"the subscription reported FilterPolicy {read['FilterPolicy']!r}, expected {_POLICY!r}")

    _await_live(sns, sqs, topic_arn, filtered_url, ctx.unique_name("warm-"))

    label_of = {ctx.unique_name("b-"): label for label in _BODIES}
    must = {i for i, label in label_of.items() if _BODIES[label][1]}
    begin = time.monotonic()
    for ident, label in label_of.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": ident, **_BODIES[label][0]}))

    control: set[str] = set()
    filtered: set[str] = set()
    while control != set(label_of) or not must <= filtered:
        if time.monotonic() - begin > 120:
            raise AssertionError(
                f"after 120 s the control queue had {len(control)}/{len(label_of)} bodies and the "
                f"filtered queue {len(filtered & must)}/{len(must)} of the matching ones")
        control |= _ids(sqs, control_url) & set(label_of)
        filtered |= _ids(sqs, filtered_url) & set(label_of)
    elapsed = time.monotonic() - begin

    # A withheld body would have travelled as fast as the control's: watch three times that long.
    watch_until = time.monotonic() + max(10.0, 3 * elapsed)
    while time.monotonic() < watch_until:
        filtered |= _ids(sqs, filtered_url) & set(label_of)

    leaked = sorted(label_of[i] for i in filtered - must)
    assert leaked == [], f"the suffix filter delivered bodies it must withhold: {leaked!r}"
    delivered = sorted(label_of[i] for i in filtered)
    expected = sorted(label for label, (_, ok) in _BODIES.items() if ok)
    assert delivered == expected, (
        f"the suffix filter delivered {delivered!r}; expected {expected!r}")
    assert control == set(label_of), (
        f"the unfiltered subscription received {len(control)} of {len(label_of)} bodies")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
