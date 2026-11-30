"""message-body-filter-matches-a-key-inside-an-array-of-objects."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-body-filter-matches-a-key-inside-an-array-of-objects"
GROUP = "filter-policy"
SERVICES = ['sns', 'sqs']


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """A MessageBody filter policy reaches through an array of objects, as in an S3 event's
    Records: a key prefix and an eventName prefix under Records each deliver the matching event,
    and the same policies withhold an event whose Records match neither.
    """
    created = json.dumps({"Records": [{"eventName": "ObjectCreated:Put",
                                       "s3": {"object": {"key": "uploads/report.csv"}}}]})
    removed = json.dumps({"Records": [{"eventName": "ObjectRemoved:Delete",
                                       "s3": {"object": {"key": "archive/report.csv"}}}]})
    by_key = {"Records": {"s3": {"object": {"key": [{"prefix": "uploads/"}]}}}}
    by_event = {"Records": {"eventName": [{"prefix": "ObjectCreated:"}]}}
    got = _deliveries(ctx, "MessageBody", [
        ("key-match", by_key, {"Message": created}),
        ("event-match", by_event, {"Message": created}),
        ("key-miss", by_key, {"Message": removed}),
        ("event-miss", by_event, {"Message": removed}),
    ], positives={"key-match", "event-match"})

    assert got["key-match"] == [created], (
        f"a Records[].s3.object.key prefix policy must deliver the matching event; got {got['key-match']!r}")
    assert got["event-match"] == [created], (
        f"a Records[].eventName prefix policy must deliver the matching event; got {got['event-match']!r}")
    assert got["key-miss"] == [], f"the key policy must withhold a non-matching event; got {got['key-miss']!r}"
    assert got["event-miss"] == [], (
        f"the eventName policy must withhold a non-matching event; got {got['event-miss']!r}")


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


def _create_topic(ctx, prefix: str, *, fifo: bool = False, attributes: dict | None = None) -> str:
    """Create a tagged topic and register its delete (an archive policy is cleared first)."""
    sns = ctx.client("sns")
    name = ctx.unique_name(prefix) + (".fifo" if fifo else "")
    attrs = dict(attributes or {})
    if fifo:
        attrs["FifoTopic"] = "true"
    arn = sns.create_topic(Name=name, Attributes=attrs,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]

    def _delete(a=arn) -> None:
        if "ArchivePolicy" in attrs:
            _teardown(lambda: sns.set_topic_attributes(
                TopicArn=a, AttributeName="ArchivePolicy", AttributeValue="{}"), "NotFound")()
        _teardown(lambda: sns.delete_topic(TopicArn=a), "NotFound")()

    ctx.on_cleanup(_delete)
    return arn


def _create_queue(ctx, prefix: str, topic_arns: list[str], *, fifo: bool = False,
                  attributes: dict | None = None) -> tuple[str, str]:
    """(url, arn) of a queue whose policy lets exactly ``topic_arns`` send to it."""
    sqs = ctx.client("sqs")
    attrs = dict(attributes or {})
    name = ctx.unique_name(prefix)
    if fifo:
        name += ".fifo"
        attrs["FifoQueue"] = "true"
    url = sqs.create_queue(QueueName=name, Attributes=attrs, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda u=url: sqs.delete_queue(QueueUrl=u),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    policy = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arns}}}]}
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps(policy)})
    return url, arn


def _subscribe(ctx, topic_arn: str, queue_arn: str, attributes: dict | None = None) -> str:
    """Subscribe the queue and register the unsubscribe; returns the subscription ARN."""
    sns = ctx.client("sns")
    arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                        Attributes=attributes or {}, ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda a=arn: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    return arn


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _receive(ctx, queue_url: str, want, *, timeout_s: float = 120.0,
             deadline: float | None = None) -> list[dict]:
    """Every message received (and deleted) until ``want(messages)`` holds or the time is up:
    ``timeout_s`` from now, or the shared monotonic ``deadline`` if that comes first."""
    sqs = ctx.client("sqs")
    seen: list[dict] = []
    own = time.monotonic() + _budget_s(ctx, timeout_s)
    deadline = own if deadline is None else min(deadline, own)
    while not want(seen) and time.monotonic() < deadline:
        wait_s = int(min(5.0, max(0.0, deadline - time.monotonic())))
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=wait_s,
                                   MessageAttributeNames=["All"], AttributeNames=["All"])
        for msg in resp.get("Messages", []):
            seen.append(msg)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


def _deliveries(ctx, scope: str, cases: list[tuple[str, dict, dict]], positives: set[str]) -> dict[str, list[str]]:
    """For each (marker, filter policy, publish kwargs) case: a topic, a raw subscription with
    that policy and one publish. Returns the bodies each case's queue received.

    The ``positives`` are awaited first; their slowest arrival bounds how long a withheld case is
    then watched (three times it, at least 15 s)."""
    sns = ctx.client("sns")
    queues = {}
    for marker, policy, publish in cases:
        topic = _create_topic(ctx, "sim2real-behav-sns-filt-")
        url, arn = _create_queue(ctx, "sim2real-behav-sns-filt-q-", [topic])
        _subscribe(ctx, topic, arn, {"RawMessageDelivery": "true", "FilterPolicyScope": scope,
                                     "FilterPolicy": json.dumps(policy)})
        queues[marker] = (topic, url, publish)
    started = time.monotonic()
    for topic, _, publish in queues.values():
        sns.publish(TopicArn=topic, **publish)
    # The positives were published together, so one deadline bounds all of their waits.
    deadline = started + _budget_s(ctx, 120.0)
    got = {m: [x["Body"] for x in _receive(ctx, queues[m][1], bool, deadline=deadline)] for m in positives}
    if not all(got.values()):
        return {m: got.get(m, []) for m in queues}  # a positive never arrived: nothing bounds a negative
    window = min(120.0, max(15.0, 3 * (time.monotonic() - started)))
    for marker, (_, url, _) in queues.items():
        if marker not in got:
            got[marker] = [x["Body"] for x in _receive(ctx, url, lambda seen: False, timeout_s=window)]
    return got


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
