"""deploy-subscription-declaring-tags-rejected-while-its-untagged-twin-subscribes."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-declaring-tags-rejected-while-its-untagged-twin-subscribes"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns", "sqs"]


def _template(topic_arn: str, queue_arn: str, *, with_tags: bool) -> str:
    props = {"TopicArn": topic_arn, "Protocol": "sqs", "Endpoint": queue_arn}
    if with_tags:
        props["Tags"] = [{"Key": "team", "Value": "ledger"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Link": {"Type": "AWS::SNS::Subscription", "Properties": props}},
    })


def _terminal(cfn, stack_id: str, budget_s: float) -> str:
    """The stack's status once no operation is in progress on it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack sat in {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    status = _terminal(cfn, stack_id, 240)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {status!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _subscribers(sns, topic_arn: str) -> list[tuple[str, str]]:
    pages = sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
    return [(s["Protocol"], s["Endpoint"]) for p in pages for s in p["Subscriptions"]]


def _validation_failures(cfn, stack_id: str) -> list[tuple]:
    """The stack's pre-deployment validation errors, by their structured fields."""
    pages = cfn.get_paginator("describe_events").paginate(StackName=stack_id, Filters={"FailedEvents": True})
    return [
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
        for p in pages for e in p["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR"
    ]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::Subscription has no Tags property: a template declaring one fails property
    validation at that path and never subscribes, while the same template without it subscribes.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-subscription.html
    """
    cfn = ctx.client("cloudformation")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-xsvc-subtags-t-"), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-xsvc-subtags-q-"), tags={"sim2real": CHECK}
    )["QueueUrl"]
    ctx.on_cleanup(_teardown(lambda: sqs.delete_queue(QueueUrl=queue_url), "AWS.SimpleQueueService.NonExistentQueue"))
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]

    bad_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-subtags-bad-"),
        TemplateBody=_template(topic_arn, queue_arn, with_tags=True),
    )["StackId"]
    ctx.on_cleanup(lambda sid=bad_id: _remove_stack(cfn, sid))
    status = _terminal(cfn, bad_id, 300)
    assert status == "ROLLBACK_COMPLETE", f"the stack declaring subscription Tags ended {status!r}"
    found = _validation_failures(cfn, bad_id)
    wanted = [("Link", "AWS::SNS::Subscription", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Link/Properties/Tags")]
    assert found == wanted, (
        "expected one property-validation failure at the subscription's Tags; got "
        "(logical id, type, validation, status, mode, path) " f"{found!r}"
    )
    stray = _subscribers(sns, topic_arn)
    assert stray == [], f"the refused template still subscribed {len(stray)} endpoint(s)"

    # The legal neighbour: the identical template without Tags subscribes the queue.
    good_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-subtags-ok-"),
        TemplateBody=_template(topic_arn, queue_arn, with_tags=False),
    )["StackId"]
    ctx.on_cleanup(lambda sid=good_id: _remove_stack(cfn, sid))
    status = _terminal(cfn, good_id, 300)
    assert status == "CREATE_COMPLETE", f"the untagged twin ended {status!r}, expected CREATE_COMPLETE"
    sub_arn = cfn.describe_stack_resource(StackName=good_id, LogicalResourceId="Link")[
        "StackResourceDetail"]["PhysicalResourceId"]
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    assert (attrs.get("TopicArn"), attrs.get("Endpoint")) == (topic_arn, queue_arn), (
        f"the twin's subscription points elsewhere: topic match {attrs.get('TopicArn') == topic_arn}, "
        f"endpoint match {attrs.get('Endpoint') == queue_arn}"
    )
    deadline = time.monotonic() + 30
    while True:
        listed = _subscribers(sns, topic_arn)
        if listed or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert listed == [("sqs", queue_arn)], (
        f"expected the queue as the topic's one subscriber, got protocols {[p for p, _ in listed]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
