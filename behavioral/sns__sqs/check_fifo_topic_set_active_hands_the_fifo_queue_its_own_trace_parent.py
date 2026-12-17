"""fifo-topic-set-active-hands-the-fifo-queue-its-own-trace-parent."""
from __future__ import annotations

import json
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "fifo-topic-set-active-hands-the-fifo-queue-its-own-trace-parent"
GROUP = "observability"
SERVICES = ["sns", "sqs"]

_LABEL = {"sim2real": CHECK}
_SEGMENT_ID = re.compile(r"[0-9a-f]{16}")


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _trace_parts(header: str) -> dict:
    return dict(part.split("=", 1) for part in header.split(";") if "=" in part)


def _publish_traced(sns, topic_arn: str, body: str) -> tuple[str, str, str]:
    """Publish with a fresh sampled X-Amzn-Trace-Id; returns (message id, root, parent)."""
    root = f"1-{int(time.time()):08x}-{os.urandom(12).hex()}"
    parent = os.urandom(8).hex()

    def add_header(request, **_kwargs):
        request.headers["X-Amzn-Trace-Id"] = f"Root={root};Parent={parent};Sampled=1"

    sns.meta.events.register("before-sign.sns.Publish", add_header)
    try:
        message_id = sns.publish(TopicArn=topic_arn, Message=body, MessageGroupId="traced",
                                 MessageDeduplicationId=os.urandom(8).hex())["MessageId"]
    finally:
        sns.meta.events.unregister("before-sign.sns.Publish", add_header)
    return message_id, root, parent


def _delivered_header(ctx, sqs, queue_url: str, message_id: str) -> str:
    """The AWSTraceHeader the queue holds on the notification for ``message_id``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 30.0)))
    while True:
        got = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
                                  MessageSystemAttributeNames=["AWSTraceHeader"])
        for msg in got.get("Messages", []):
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
            if json.loads(msg["Body"]).get("MessageId") == message_id:
                header = msg.get("Attributes", {}).get("AWSTraceHeader")
                assert header, f"the notification arrived without AWSTraceHeader: {msg!r}"
                return header
        if time.monotonic() > deadline:
            raise AssertionError(f"notification {message_id!r} never reached the queue")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A FIFO topic set to PassThrough hands the queue the publisher's trace header unchanged.
    SetTopicAttributes then takes TracingConfig=Active on it, and the FIFO queue gets the
    publisher's root and sampling decision under a new Parent the topic minted in its place.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-active-tracing.html
    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-services-sns.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    xray = ctx.client("xray")

    topic = sns.create_topic(Name=ctx.unique_name("sim2real-xsvc-trcf-t-") + ".fifo",
                             Attributes={"FifoTopic": "true"},
                             Tags=[{"Key": k, "Value": v} for k, v in _LABEL.items()])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic), "NotFound"))

    queue_url = sqs.create_queue(QueueName=ctx.unique_name("sim2real-xsvc-trcf-q-") + ".fifo",
                                 Attributes={"FifoQueue": "true"}, tags=_LABEL)["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url,
                                         AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic}}}]})})

    # The topic may write trace segments only through an X-Ray resource policy naming it.
    policy_name = ctx.unique_name("sim2real-xsvc-trcf-p-")
    xray.put_resource_policy(PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Sid": "FifoTopicTraces", "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": ["xray:PutTraceSegments", "xray:GetSamplingRules",
                       "xray:GetSamplingTargets"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account},
                          "StringLike": {"aws:SourceArn": topic}}}]}))
    ctx.on_cleanup(_teardown(lambda: xray.delete_resource_policy(PolicyName=policy_name),
                             "ResourceNotFoundException"))

    sub = sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))

    sns.set_topic_attributes(TopicArn=topic, AttributeName="TracingConfig",
                             AttributeValue="PassThrough")
    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert (attrs.get("FifoTopic"), attrs.get("TracingConfig")) == ("true", "PassThrough"), (
        f"the FIFO topic reads FifoTopic={attrs.get('FifoTopic')!r} "
        f"TracingConfig={attrs.get('TracingConfig')!r} after setting PassThrough")

    msg_id, root, parent = _publish_traced(sns, topic, "through a pass-through FIFO topic")
    passed = _trace_parts(_delivered_header(ctx, sqs, queue_url, msg_id))
    assert passed == {"Root": root, "Parent": parent, "Sampled": "1"}, (
        f"a PassThrough FIFO topic delivered trace header {passed!r}; the publisher sent "
        f"Root={root};Parent={parent};Sampled=1")

    sns.set_topic_attributes(TopicArn=topic, AttributeName="TracingConfig",
                             AttributeValue="Active")
    attrs = sns.get_topic_attributes(TopicArn=topic)["Attributes"]
    assert (attrs.get("FifoTopic"), attrs.get("TracingConfig")) == ("true", "Active"), (
        f"the FIFO topic reads FifoTopic={attrs.get('FifoTopic')!r} "
        f"TracingConfig={attrs.get('TracingConfig')!r} after setting Active")

    msg_id, root, parent = _publish_traced(sns, topic, "through an actively traced FIFO topic")
    traced = _trace_parts(_delivered_header(ctx, sqs, queue_url, msg_id))
    assert (traced.get("Root"), traced.get("Sampled")) == (root, "1"), (
        f"the FIFO queue got trace header {traced!r}; the publisher's root was {root!r}")
    assert traced.get("Parent") != parent, (
        "an Active FIFO topic must replace the publisher's Parent with one it mints, yet the "
        "delivered Parent is the publisher's")
    assert _SEGMENT_ID.fullmatch(traced.get("Parent") or ""), (
        f"the Parent the Active FIFO topic delivered, {traced.get('Parent')!r}, is not 16 hex digits")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
