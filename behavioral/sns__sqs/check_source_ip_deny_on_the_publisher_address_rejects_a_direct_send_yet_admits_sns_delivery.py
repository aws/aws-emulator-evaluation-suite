"""source-ip-deny-on-the-publisher-address-rejects-a-direct-send-yet-admits-sns-delivery."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-ip-deny-on-the-publisher-address-rejects-a-direct-send-yet-admits-sns-delivery"
GROUP = "access-policy"
SERVICES = ["sns", "sqs"]

_ATTEMPTS = 10
_NO_QUEUE = "AWS.SimpleQueueService.NonExistentQueue"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _policy(partition, account, queue_arn, topic_arn, cidrs):
    statements = [{
        "Sid": "TopicDelivers", "Effect": "Allow",
        "Principal": {"Service": "sns.amazonaws.com"},
        "Action": "sqs:SendMessage", "Resource": queue_arn,
        "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
    }]
    if cidrs:
        statements.append({
            "Sid": "NothingFromPublisherAddress", "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root",
                          "Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage", "Resource": queue_arn,
            "Condition": {"IpAddress": {"aws:SourceIp": cidrs}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _send_until(sqs, url, tag, want_denied):
    """Send fresh bodies until the stored policy is the one in force: ``(body, error, accepted)``."""
    accepted = []
    for attempt in range(_ATTEMPTS):
        body = f"{tag}-{attempt}"
        try:
            sqs.send_message(QueueUrl=url, MessageBody=body)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if want_denied:
                return body, exc, accepted
        else:
            accepted.append(body)
            if not want_denied:
                return body, None, accepted
        # A queue policy change takes a short while to apply everywhere.
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(
        f"after {_ATTEMPTS} sends the queue still {'accepted' if want_denied else 'refused'} "
        f"SendMessage; accepted {accepted!r}"
    )


def _await_body(sqs, url, body, budget_s=90.0):
    """Receive until ``body`` arrives; every body seen on the way is returned too."""
    seen = []
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        for m in sqs.receive_message(
                QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5).get("Messages", []):
            seen.append(m["Body"])
            sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
        if body in seen:
            return seen
    raise AssertionError(f"{body!r} did not arrive within {budget_s:.0f}s; received {seen!r}")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SNS sends to SQS from its own address: a queue policy denying the publisher's address refuses
    the publisher's direct SendMessage, yet the publisher's message published to SNS is delivered.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-keys.html
    """
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    cidrs = ctx.ingress_cidrs()
    run_id = uuid.uuid4().hex[:10]

    url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-ipq-"), tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=url), _NO_QUEUE))
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-ipt-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))

    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _policy(partition, ctx.account, queue_arn, topic_arn, cidrs)})
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
        Attributes={"RawMessageDelivery": "true"}, ReturnSubscriptionArn=True,
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    denied_body, err, early = _send_until(sqs, url, f"{run_id}-direct", want_denied=True)
    code, msg = err.response["Error"]["Code"], err.response["Error"]["Message"]
    assert code == "AccessDenied", f"a direct send from the publisher's address got {(code, msg)!r}, expected AccessDenied"
    # The principal and queue ARNs in the message are run-specific; only their shape is read.
    assert msg.startswith("User: arn:") and msg.endswith(
        " with an explicit deny in a resource-based policy"), (
        f"a direct send from the publisher's address was not refused by a resource-based explicit deny: {msg!r}")
    assert " is not authorized to perform: sqs:sendmessage on resource: arn:" in msg, (
        f"a direct send from the publisher's address was not refused for sqs:sendmessage on a queue: {msg!r}")

    published = f"{run_id}-via-topic"
    sns.publish(TopicArn=topic_arn, Message=published)
    seen = _await_body(sqs, url, published)
    assert denied_body not in seen, f"the refused direct body {denied_body!r} was delivered: {seen!r}"
    assert set(seen) <= set(early) | {published}, (
        f"the queue held bodies nobody sent: {sorted(set(seen) - set(early) - {published})!r}"
    )

    # Dropping only the address deny lets the identical direct send through.
    sqs.set_queue_attributes(QueueUrl=url, Attributes={
        "Policy": _policy(partition, ctx.account, queue_arn, topic_arn, [])})
    restored, _, _ = _send_until(sqs, url, f"{run_id}-restored", want_denied=False)
    _await_body(sqs, url, restored)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
