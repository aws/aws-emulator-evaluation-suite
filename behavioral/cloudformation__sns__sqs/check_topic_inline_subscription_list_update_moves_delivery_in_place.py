"""topic-inline-subscription-list-update-moves-delivery-in-place."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-inline-subscription-list-update-moves-delivery-in-place"
GROUP = "deploy"
SERVICES = ['cloudformation', 'sns', 'sqs']


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:eventing", "dp:api", "plane:data")
def run(ctx) -> None:
    """Changing an AWS::SNS::Topic's inline Subscription from one queue to another updates the
    topic in place: the stack reaches UPDATE_COMPLETE with the same TopicArn, the topic lists only
    the new queue, and a publish reaches the new queue and not the old one.
    """
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-behav-sns-inlsub-")
    topic_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{stack}-topic"
    old_url, old_arn = _create_queue(ctx, "sim2real-behav-sns-inlsub-old-", [topic_arn])
    new_url, new_arn = _create_queue(ctx, "sim2real-behav-sns-inlsub-new-", [topic_arn])

    def template(queue_arn: str) -> dict:
        return {"Resources": {"Topic": {"Type": "AWS::SNS::Topic", "Properties": {
                    "TopicName": f"{stack}-topic",
                    "Subscription": [{"Protocol": "sqs", "Endpoint": queue_arn}]}}},
                "Outputs": {"TopicArn": {"Value": {"Ref": "Topic"}}}}

    ctx.on_cleanup(lambda: _delete_stack(ctx, stack))
    status, out = _stack(ctx, stack, template(old_arn))
    assert status == "CREATE_COMPLETE" and out["TopicArn"] == topic_arn, f"create ended {status} with {out!r}"
    old_subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn)["Subscriptions"]
    for sub in old_subs:
        ctx.on_cleanup(_teardown(lambda a=sub["SubscriptionArn"]: sns.unsubscribe(SubscriptionArn=a), "NotFound"))

    status, out = _stack(ctx, stack, template(new_arn), update=True)
    assert status == "UPDATE_COMPLETE", f"the Subscription-list update ended {status}"
    assert out["TopicArn"] == topic_arn, f"the in-place update replaced the topic: {out!r}"
    new_subs = sns.list_subscriptions_by_topic(TopicArn=topic_arn)["Subscriptions"]
    for sub in new_subs:
        ctx.on_cleanup(_teardown(lambda a=sub["SubscriptionArn"]: sns.unsubscribe(SubscriptionArn=a), "NotFound"))
    endpoints = [s["Endpoint"] for s in new_subs]
    assert endpoints == [new_arn], f"after the update the topic lists {endpoints!r}, expected only {new_arn!r}"

    marker = ctx.unique_name("sim2real-n-")
    started = time.monotonic()
    sns.publish(TopicArn=topic_arn, Message=marker)
    got = _receive(ctx, new_url, lambda seen: bool(seen))
    assert [json.loads(m["Body"]).get("Message") for m in got] == [marker], f"the new queue received {got!r}"
    stale = _receive(ctx, old_url, lambda seen: False, timeout_s=max(15.0, 3 * (time.monotonic() - started)))
    assert stale == [], f"the removed queue still received {len(stale)} message(s)"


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


def _receive(ctx, queue_url: str, want, *, timeout_s: float = 120.0) -> list[dict]:
    """Every message received (and deleted) until ``want(messages)`` holds or the time is up."""
    sqs = ctx.client("sqs")
    seen: list[dict] = []
    deadline = time.monotonic() + timeout_s
    while not want(seen) and time.monotonic() < deadline:
        resp = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
                                   MessageAttributeNames=["All"], AttributeNames=["All"])
        for msg in resp.get("Messages", []):
            seen.append(msg)
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=msg["ReceiptHandle"])
    return seen


def _stack(ctx, name: str, template: dict, *, update: bool = False) -> tuple[str, dict]:
    """Create or update ``name`` and wait for it to settle; (status, outputs)."""
    cfn = ctx.client("cloudformation")
    call = cfn.update_stack if update else cfn.create_stack
    call(StackName=name, TemplateBody=json.dumps(template), Tags=[{"Key": "sim2real", "Value": CHECK}])
    deadline = time.monotonic() + 600
    while (stack := cfn.describe_stacks(StackName=name)["Stacks"][0])["StackStatus"].endswith("IN_PROGRESS"):
        assert time.monotonic() < deadline, f"stack {name} still {stack['StackStatus']} after 600s"
        time.sleep(5)
    return stack["StackStatus"], {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _delete_stack(ctx, name: str) -> None:
    """Delete ``name`` and wait for DELETE_COMPLETE; a stack that never existed is already gone."""
    cfn = ctx.client("cloudformation")
    try:
        found = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        error = exc.response.get("Error", {})
        if error.get("Code") == "ValidationError" and "does not exist" in str(error.get("Message", "")):
            return
        raise
    stack_id = found["StackId"]
    if found["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + 600
    while (status := cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]) != "DELETE_COMPLETE":
        assert status != "DELETE_FAILED" and time.monotonic() < deadline, f"stack {name} delete ended {status}"
        time.sleep(5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
