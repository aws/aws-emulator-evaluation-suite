"""publisher-trace-header-reaches-the-queue-as-its-aws-trace-header."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publisher-trace-header-reaches-the-queue-as-its-aws-trace-header"
GROUP = "eventing"
SERVICES = ["sns", "sqs"]

_TAG = {"Key": "sim2real", "Value": "behavioral"}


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


def _mint_trace_header() -> tuple[str, str]:
    """An unsampled X-Ray header (root, full header) whose root embeds the current epoch."""
    root = f"1-{int(time.time()):08x}-{uuid.uuid4().hex[:24]}"
    parent = uuid.uuid4().hex[:16]
    return root, f"Root={root};Parent={parent};Sampled=0"


def _fields(header: str) -> dict:
    """Split ``Key=Value;Key=Value`` into a dict."""
    return dict(part.split("=", 1) for part in header.split(";") if "=" in part)


def _drain(sqs, url: str, want: set, budget_s: float = 90.0) -> dict:
    """MessageId of the SNS envelope -> (envelope, system attributes) until every id in ``want``."""
    got: dict = {}
    deadline = time.monotonic() + budget_s
    while not want <= set(got):
        resp = sqs.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2,
            MessageSystemAttributeNames=["All"],
        )
        for msg in resp.get("Messages", []):
            envelope = json.loads(msg["Body"])
            got[envelope["MessageId"]] = (envelope, msg.get("Attributes", {}))
            sqs.delete_message(QueueUrl=url, ReceiptHandle=msg["ReceiptHandle"])
        if time.monotonic() > deadline:
            raise AssertionError(
                f"expected deliveries for {sorted(want)!r} within {budget_s}s, got {sorted(got)!r}"
            )
    return got


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:eventing", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A trace header sent with Publish arrives on the SQS subscriber as AWSTraceHeader with the
    publisher's root and sampling decision, while a publish without one carries no trace header.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-active-tracing.html
    Reference: https://docs.aws.amazon.com/xray/latest/devguide/xray-services-sqs.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    queue_name = ctx.unique_name("sim2real-xsvc-trace-q-")
    url = sqs.create_queue(QueueName=queue_name, tags={_TAG["Key"]: _TAG["Value"]})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-trace-t-"), Tags=[_TAG])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    root, header = _mint_trace_header()

    def _add_header(request, **_kwargs):
        request.headers["X-Amzn-Trace-Id"] = header

    sns.meta.events.register("before-sign.sns.Publish", _add_header)
    traced_id = sns.publish(TopicArn=topic_arn, Message="traced publish")["MessageId"]
    sns.meta.events.unregister("before-sign.sns.Publish", _add_header)
    plain_id = sns.publish(TopicArn=topic_arn, Message="untraced publish")["MessageId"]

    got = _drain(sqs, url, {traced_id, plain_id})

    traced_env, traced_attrs = got[traced_id]
    assert traced_env.get("Message") == "traced publish", (
        f"expected the traced delivery to carry its own body, got {traced_env.get('Message')!r}"
    )
    delivered = traced_attrs.get("AWSTraceHeader")
    assert delivered is not None, (
        f"expected the traced publish to reach the queue with an AWSTraceHeader system attribute, "
        f"got attributes {sorted(traced_attrs)!r}"
    )
    fields = _fields(delivered)
    assert fields.get("Root") == root, (
        f"expected AWSTraceHeader to keep the publisher's root {root!r}, got {delivered!r}"
    )
    assert fields.get("Sampled") == "0", (
        f"expected AWSTraceHeader to keep the publisher's unsampled decision, got {delivered!r}"
    )

    plain_env, plain_attrs = got[plain_id]
    assert plain_env.get("Message") == "untraced publish", (
        f"expected the untraced delivery to carry its own body, got {plain_env.get('Message')!r}"
    )
    assert "AWSTraceHeader" not in plain_attrs, (
        f"expected a publish sent without a trace header to arrive without AWSTraceHeader, got "
        f"{plain_attrs.get('AWSTraceHeader')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
