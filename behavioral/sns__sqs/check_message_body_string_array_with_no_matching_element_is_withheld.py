"""message-body-string-array-with-no-matching-element-is-withheld."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-string-array-with-no-matching-element-is-withheld"
GROUP = "filter-policy"
SERVICES = ["sns", "sqs"]

_POLICY = {"labels": ["urgent"]}

_DELIVERED = {
    "array-holds-match": {"labels": ["low", "urgent", "billing"]},
    "scalar-match": {"labels": "urgent"},
}
_WITHHELD = {
    "array-without-match": {"labels": ["low", "billing"]},
    "empty-array": {"labels": []},
    "array-case-differs": {"labels": ["Urgent", "URGENT"]},
    "array-element-prefixed": {"labels": ["urgently", "non-urgent"]},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _subscribed_queue(ctx, sns, sqs, topic_arn: str, label: str, attributes: dict) -> str:
    """Create a queue only this topic may send to, subscribe it raw, and return its URL."""
    url = sqs.create_queue(QueueName=ctx.unique_name(f"sim2real-xsvc-arrbody-{label}-"),
                           tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue", "QueueDoesNotExist"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                       "Action": "sqs:SendMessage", "Resource": arn,
                       "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}}}],
    })})
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn, ReturnSubscriptionArn=True,
                        Attributes={"RawMessageDelivery": "true", **attributes})["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    return url


def _labels_received(sqs, url: str) -> list[str]:
    """The `kind` of each waiting body, deleting what it reads."""
    out = []
    resp = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=1)
    for msg in resp.get("Messages", []):
        out.append(json.loads(msg["Body"]).get("kind", ""))
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


def _gather(sqs, url: str, expected: set[str], budget_s: float) -> tuple[float, set[str]]:
    """Read until every kind in ``expected`` arrived; the seconds it took and all kinds seen."""
    began = time.monotonic()
    kinds: set[str] = set()
    while not expected <= kinds:
        if time.monotonic() - began > budget_s:
            raise AssertionError(
                f"in {budget_s}s the queue received {sorted(kinds)!r}, lacking {sorted(expected - kinds)!r}")
        kinds.update(_labels_received(sqs, url))
    return time.monotonic() - began, kinds


@tags("axis:negative-delivery", "cap:c1", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under FilterPolicyScope=MessageBody, a body array of strings matches when any one element
    equals the policy value: an array with no equal element, an empty array, a case variant or a
    longer string is withheld, while the array holding the value and the scalar value deliver.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/example-filter-policies.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-arrbody-"),
                                 Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(lambda: sns.delete_topic(TopicArn=topic_arn))

    filtered = _subscribed_queue(ctx, sns, sqs, topic_arn, "filtered",
                                 {"FilterPolicyScope": "MessageBody", "FilterPolicy": json.dumps(_POLICY)})
    everything = _subscribed_queue(ctx, sns, sqs, topic_arn, "all", {})

    # A matching body is republished until it lands, so the filtered path is known live.
    for _ in range(10):
        sns.publish(TopicArn=topic_arn, Message=json.dumps({"kind": "warmup", "labels": ["urgent"]}))
        if "warmup" in _labels_received(sqs, filtered) + _labels_received(sqs, filtered):
            break
    else:
        raise AssertionError("a body whose array holds the policy value never reached the filtered queue")

    for kind, body in {**_DELIVERED, **_WITHHELD}.items():
        sns.publish(TopicArn=topic_arn, Message=json.dumps({**body, "kind": kind}))

    every = set(_DELIVERED) | set(_WITHHELD)
    latency, unfiltered = _gather(sqs, everything, every, 120.0)
    assert every <= unfiltered, f"the unfiltered queue must receive every body, got {sorted(unfiltered)!r}"

    _, got = _gather(sqs, filtered, set(_DELIVERED), 120.0)
    hold_until = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < hold_until:
        got.update(_labels_received(sqs, filtered))
    got.discard("warmup")

    leaked = sorted(got & set(_WITHHELD))
    assert leaked == [], f"bodies whose labels hold no element equal to 'urgent' were delivered: {leaked!r}"
    assert got == set(_DELIVERED), (
        f"the filtered queue must receive exactly {sorted(_DELIVERED)!r}; got {sorted(got)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
