"""opsitem-with-a-malformed-notification-arn-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "opsitem-with-a-malformed-notification-arn-rejected"
GROUP = "opscenter-notifications"
SERVICES = ["sns", "sqs", "ssm"]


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


def _wait_budget(ctx, cap_s: float) -> float:
    """``cap_s``, or less when the runner has less time left, so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _topic_and_queue(ctx, sns, sqs, stem):
    """A topic ssm.amazonaws.com may publish to, fanned out to a queue the check reads."""
    tags_ = [{"Key": "sim2real", "Value": stem}]
    topic_arn = sns.create_topic(Name=ctx.unique_name(f"{stem}-t-"), Tags=tags_)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sns.set_topic_attributes(TopicArn=topic_arn, AttributeName="Policy", AttributeValue=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "OpsCenterPublishes",
            "Effect": "Allow",
            "Principal": {"Service": "ssm.amazonaws.com"},
            "Action": "SNS:Publish",
            "Resource": topic_arn,
            "Condition": {"StringEquals": {"AWS:SourceAccount": ctx.account}},
        }],
    }))
    queue_url = sqs.create_queue(QueueName=ctx.unique_name(f"{stem}-q-"),
                                 tags={"sim2real": stem})["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                             "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=queue_url, Attributes={"Policy": json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "sqs:SendMessage",
            "Resource": queue_arn,
            "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
        }],
    })})
    sub_arn = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn,
                            Attributes={"RawMessageDelivery": "true"},
                            ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))
    return topic_arn, queue_url


def _drain(sqs, queue_url):
    """Every message currently receivable, deleted as it is read."""
    got = []
    resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    for msg in resp.get("Messages", []):
        got.append(msg["Body"])
        sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return got


def _await_event(ctx, sqs, queue_url, ops_id, event):
    """Parsed notifications received until one is ``event`` for ``ops_id``; raises on timeout."""
    budget = _wait_budget(ctx, 240.0)
    deadline = time.monotonic() + budget
    seen = []
    while True:
        seen.extend(json.loads(body) for body in _drain(sqs, queue_url))
        if any(n.get("opsItemId") == ops_id and n.get("notificationEventType") == event
               for n in seen):
            return seen
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"no {event} notification for the OpsItem reached the queue in {budget:.0f}s; "
                f"received {seen!r}"
            )
        time.sleep(1)


def _refusal(fn):
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _titled(ssm, title):
    """Ids of OpsItems whose title is exactly ``title``."""
    found = []
    for page in ssm.get_paginator("describe_ops_items").paginate(
            OpsItemFilters=[{"Key": "Title", "Values": [title], "Operator": "Equal"}]):
        found.extend(s["OpsItemId"] for s in page["OpsItemSummaries"] if s.get("Title") == title)
    return found


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:eventing",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateOpsItem refuses a Notifications entry that is not an SNS ARN with
    OpsItemInvalidParameterException and creates nothing, while the topic's own ARN is accepted
    and notified.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_CreateOpsItem.html
    """
    ssm = ctx.client("ssm")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    topic_arn, queue_url = _topic_and_queue(ctx, sns, sqs, "sim2real-xsvc-opsr")

    refused_title = ctx.unique_name("sim2real-xsvc-opsr-bad-")
    code, message = _refusal(lambda: ssm.create_ops_item(
        Title=refused_title, Source="sim2real", Description="malformed notification ARN",
        Notifications=[{"Arn": topic_arn.replace("arn:aws:sns:", "sns:", 1)}],
        Tags=[{"Key": "sim2real", "Value": "opsr"}],
    ))
    # AWS appends a parenthesised request trailer, which carries a per-request id.
    head = message.split(" (Service: ", 1)[0]
    assert (code, head) == ("OpsItemInvalidParameterException",
                            "The SNS ARN entered for Notifications is not valid."), (
        f"a malformed notification ARN was refused with {code!r}: {message!r}"
    )

    accepted_title = ctx.unique_name("sim2real-xsvc-opsr-ok-")
    ops_id = ssm.create_ops_item(
        Title=accepted_title, Source="sim2real", Description="valid notification ARN",
        Notifications=[{"Arn": topic_arn}], Tags=[{"Key": "sim2real", "Value": "opsr"}],
    )["OpsItemId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_ops_item(OpsItemId=ops_id),
                             "OpsItemNotFoundException"))
    arrived = _await_event(ctx, sqs, queue_url, ops_id, "CREATE_OPSITEM")
    assert all(n.get("opsItemId") == ops_id for n in arrived), (
        f"the topic carried a notification for an OpsItem other than the accepted one: {arrived!r}"
    )

    budget = _wait_budget(ctx, 60.0)
    deadline = time.monotonic() + budget
    while True:
        listed = _titled(ssm, accepted_title)
        if ops_id in listed:
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"DescribeOpsItems never listed the accepted OpsItem in {budget:.0f}s")
        time.sleep(2)
    refused = _titled(ssm, refused_title)
    assert refused == [], f"the refused CreateOpsItem left {len(refused)} OpsItem(s) behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
