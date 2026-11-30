"""message-body-anything-but-filter-withholds-listed-values-and-a-missing-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-anything-but-filter-withholds-listed-values-and-a-missing-key"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"status": [{"anything-but": ["cancelled", "void"]}]}
# name -> (body fields beside the id, whether anything-but must deliver it)
_PAYLOADS = {
    "unlisted": ({"status": "shipped"}, True),
    "listed-value-other-case": ({"status": "Cancelled"}, True),
    "array-with-unlisted": ({"status": ["cancelled", "shipped"]}, True),
    "listed-first": ({"status": "cancelled"}, False),
    "listed-second": ({"status": "void"}, False),
    "array-only-listed": ({"status": ["void"]}, False),
    "key-absent": ({"state": "shipped"}, False),
}


def _teardown(undo, *not_found: str):
    """Make a cleanup from ``undo`` that tolerates only the given not-found codes."""

    def act() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return act


def _new_queue(ctx, sqs, tag: str, topic_arn: str) -> tuple[str, str]:
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-abut-{tag}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage",
        "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(grant)})
    return url, arn


def _link(ctx, sns, topic_arn: str, queue_arn: str, attributes: dict) -> str:
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes={"RawMessageDelivery": "true", **attributes},
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    return arn


def _arrived(sqs, url: str) -> set[str]:
    """Long-poll once, delete the batch and return the `id` of each JSON body."""
    batch = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2).get(
        "Messages", [])
    if batch:
        sqs.delete_message_batch(QueueUrl=url, Entries=[
            {"Id": str(x), "ReceiptHandle": m["ReceiptHandle"]} for x, m in enumerate(batch)])
    return {json.loads(m["Body"])["id"] for m in batch}


def _make_live(sns, sqs, topic_arn: str, url: str, marker: str) -> None:
    """Publish an unlisted status until the filtered queue holds it."""
    for _ in range(5):
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": marker, "status": "packed"}))
        until = time.monotonic() + 20
        while time.monotonic() < until:
            if marker in _arrived(sqs, url):
                return
    raise AssertionError("the filtered queue never received the warm-up with an unlisted status")


@tags("axis:negative-delivery", "cap:c7", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Under scope MessageBody, `{"anything-but": ["cancelled", "void"]}` withholds a listed status,
    an array of only listed ones and a body without the key; another casing of a listed value or
    an array holding an unlisted element is delivered.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/string-value-matching.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-abut-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    filtered_url, filtered_arn = _new_queue(ctx, sqs, "f", topic_arn)
    control_url, control_arn = _new_queue(ctx, sqs, "c", topic_arn)
    sub = _link(ctx, sns, topic_arn, filtered_arn,
                {"FilterPolicy": json.dumps(_POLICY), "FilterPolicyScope": "MessageBody"})
    _link(ctx, sns, topic_arn, control_arn, {})

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub)["Attributes"]
    assert attrs["FilterPolicyScope"] == "MessageBody", (
        f"scope read back as {attrs['FilterPolicyScope']!r}, expected 'MessageBody'")
    assert json.loads(attrs["FilterPolicy"]) == _POLICY, (
        f"policy read back as {attrs['FilterPolicy']!r}, expected {_POLICY!r}")

    _make_live(sns, sqs, topic_arn, filtered_url, ctx.unique_name("warm-"))

    name_of = {ctx.unique_name("s-"): name for name in _PAYLOADS}
    deliver = {i for i, name in name_of.items() if _PAYLOADS[name][1]}
    t_start = time.monotonic()
    for ident, name in name_of.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"id": ident, **_PAYLOADS[name][0]}))

    at_control: set[str] = set()
    at_filtered: set[str] = set()
    while at_control != set(name_of) or not deliver <= at_filtered:
        if time.monotonic() - t_start > 120:
            raise AssertionError(
                f"after 120 s the control queue had {len(at_control)}/{len(name_of)} bodies and "
                f"the filtered queue {len(at_filtered & deliver)}/{len(deliver)} deliverable ones")
        at_control |= _arrived(sqs, control_url) & set(name_of)
        at_filtered |= _arrived(sqs, filtered_url) & set(name_of)
    trip = time.monotonic() - t_start

    # Withheld bodies shared the control's trip; watch the filtered queue for three of them.
    close = time.monotonic() + max(10.0, 3 * trip)
    while time.monotonic() < close:
        at_filtered |= _arrived(sqs, filtered_url) & set(name_of)

    leaked = sorted(name_of[i] for i in at_filtered - deliver)
    assert leaked == [], f"anything-but delivered bodies it must withhold: {leaked!r}"
    got = sorted(name_of[i] for i in at_filtered)
    want = sorted(n for n, (_, ok) in _PAYLOADS.items() if ok)
    assert got == want, f"anything-but delivered {got!r}; expected {want!r}"
    assert at_control == set(name_of), (
        f"the unfiltered subscription received {len(at_control)} of {len(name_of)} bodies")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
