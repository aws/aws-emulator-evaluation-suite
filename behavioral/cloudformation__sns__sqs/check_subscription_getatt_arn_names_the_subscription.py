"""subscription-getatt-arn-names-the-subscription."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subscription-getatt-arn-names-the-subscription"
GROUP = "deploy"
SERVICES = ['cloudformation', 'sns', 'sqs']


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::SNS::Subscription's Fn::GetAtt Arn equals its Ref, the subscription ARN that
    GetSubscriptionAttributes reads back with the template's topic and queue.
    """
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-behav-sns-subarn-")
    topic_arn = f"arn:aws:sns:{ctx.region}:{ctx.account}:{stack}-topic"
    _, queue_arn = _create_queue(ctx, "sim2real-behav-sns-subarn-q-", [topic_arn])
    template = {"Resources": {
        "Topic": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": f"{stack}-topic"}},
        "Sub": {"Type": "AWS::SNS::Subscription", "Properties": {
            "TopicArn": {"Ref": "Topic"}, "Protocol": "sqs", "Endpoint": queue_arn}}},
        "Outputs": {"SubRef": {"Value": {"Ref": "Sub"}}, "SubArn": {"Value": {"Fn::GetAtt": ["Sub", "Arn"]}}}}

    ctx.on_cleanup(lambda: _delete_stack(ctx, stack))
    status, out = _stack(ctx, stack, template)
    assert status == "CREATE_COMPLETE", f"the stack ended {status}"
    assert out["SubRef"].startswith(f"{topic_arn}:"), f"Ref Sub was {out['SubRef']!r}"
    assert out["SubArn"] == out["SubRef"], f"GetAtt Sub.Arn {out['SubArn']!r} differs from Ref {out['SubRef']!r}"
    attrs = sns.get_subscription_attributes(SubscriptionArn=out["SubArn"])["Attributes"]
    assert (attrs["TopicArn"], attrs["Endpoint"]) == (topic_arn, queue_arn), f"GetAtt Arn read back {attrs!r}"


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
