"""message-structure-json-repeated-key-delivers-its-last-value."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-structure-json-repeated-key-delivers-its-last-value"
GROUP = "message-structure"
SERVICES = ["sns"]

_LABEL = "sns-structure-repeated-key"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _gone_ok(undo, *codes: str):
    """Cleanup wrapper: ``undo()`` may answer only the given not-found codes; anything else raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _object_text(*pairs: tuple[str, str]) -> str:
    """A JSON object written pair by pair, so a key may deliberately appear twice."""
    return "{" + ", ".join(f"{json.dumps(k)}: {json.dumps(v)}" for k, v in pairs) + "}"


def _texts(ctx, url: str) -> list[str]:
    """Notification texts one short receive returns from ``url``; each is deleted once read."""
    sqs = ctx.client("sqs")
    out = []
    for msg in sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10,
                                   WaitTimeSeconds=1).get("Messages", []):
        out.append(json.loads(msg["Body"])["Message"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
    return out


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """With MessageStructure=json a body naming the "sqs" or "default" key twice is accepted, and the
    SQS subscriber receives that key's last value, never the earlier one or both.

    Reference: https://docs.aws.amazon.com/sns/latest/api/API_Publish.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    tname = ctx.unique_name("sim2real-behav-sns-rkt-")
    topic = sns.create_topic(Name=tname, Tags=[{"Key": "sim2real", "Value": _LABEL}])["TopicArn"]
    ctx.on_cleanup(_gone_ok(lambda t=topic: sns.delete_topic(TopicArn=t), "NotFound"))
    assert re.fullmatch(rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(tname)}", topic), (
        f"CreateTopic should return the ARN of topic {tname!r} in this account and Region, got {topic!r}")
    qname = ctx.unique_name("sim2real-behav-sns-rkq-")
    url = sqs.create_queue(QueueName=qname, tags={"sim2real": _LABEL})["QueueUrl"]
    ctx.on_cleanup(_gone_ok(lambda u=url: sqs.delete_queue(QueueUrl=u),
                            "AWS.SimpleQueueService.NonExistentQueue"))
    assert re.fullmatch(rf"https?://[^/]+/{ctx.account}/{re.escape(qname)}", url), (
        f"CreateQueue should return the URL of queue {qname!r} in this account, got {url!r}")
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    assert re.fullmatch(rf"arn:[^:]+:sqs:{re.escape(ctx.region)}:{ctx.account}:{re.escape(qname)}", queue_arn), (
        f"the queue ARN should name queue {qname!r} in this account and Region, got {queue_arn!r}")
    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
        }],
    })})
    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_gone_ok(lambda s=sub: sns.unsubscribe(SubscriptionArn=s), "NotFound"))
    assert re.fullmatch(rf"{re.escape(topic)}:[^:]+", sub), (
        f"the subscription ARN should be the topic ARN followed by ':' and an id, got {sub!r}")

    mark = ctx.unique_name("sim2real-behav-sns-rk-msg-")
    bodies = {
        # "sqs" given twice beside a default: the second sqs value is the one delivered
        f"{mark}-sqs-second": _object_text(("default", f"{mark}-default-a"),
                                           ("sqs", f"{mark}-sqs-first"),
                                           ("sqs", f"{mark}-sqs-second")),
        # no sqs key, "default" given twice: the second default is the one delivered
        f"{mark}-default-second": _object_text(("default", f"{mark}-default-first"),
                                               ("default", f"{mark}-default-second")),
    }
    for body in bodies.values():
        resp = sns.publish(TopicArn=topic, MessageStructure="json", Message=body)
        assert re.fullmatch(_UUID, resp.get("MessageId") or ""), (
            f"a structured body repeating a key should be accepted with a UUID MessageId, got {resp!r}")

    want = set(bodies)
    seen: set[str] = set()
    left = ctx.time_left()
    budget = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    start = time.monotonic()
    while not want <= seen:
        assert time.monotonic() - start < budget, (
            f"after {budget:.0f}s the queue still lacks {sorted(want - seen)!r}; saw {sorted(seen)!r}")
        seen.update(_texts(ctx, url))
    latency = time.monotonic() - start
    # keep reading past the measured delivery time so an earlier value delivered as well is seen
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        seen.update(_texts(ctx, url))
    assert seen == want, (
        f"each publish should deliver only the repeated key's last value; extra {sorted(seen - want)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
