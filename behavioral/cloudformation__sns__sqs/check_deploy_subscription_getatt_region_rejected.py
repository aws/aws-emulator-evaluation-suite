"""deploy-subscription-getatt-region-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-getatt-region-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns", "sqs"]

_STACK_DEADLINE_S = 600.0


def _stack_status(cf, stack_id: str, budget_s: float = _STACK_DEADLINE_S) -> str:
    """Poll the stack until it leaves every *_IN_PROGRESS status, then return that status."""
    end = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(3)


def _drop_stack(cf, holder: dict) -> None:
    """Delete the stack this check created and wait for DELETE_COMPLETE; anything else raises."""
    stack_id = holder.get("id")
    if stack_id is None:
        return
    if cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    _stack_status(cf, stack_id)
    cf.delete_stack(StackName=stack_id)
    final = _stack_status(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {final!r}")


def _launch(ctx, cf, name: str, body: str) -> str:
    """CreateStack with a sim2real tag; the delete is registered before the call returns an id."""
    holder: dict = {}
    ctx.on_cleanup(lambda: _drop_stack(cf, holder))
    holder["id"] = cf.create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": name}]
    )["StackId"]
    return holder["id"]


def _refusal(call) -> tuple:
    """(code, message) of the error ``call()`` raises; an unexpected success raises instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _template(topic_name: str, queue_name: str, attribute: str) -> str:
    return json.dumps({
        "Resources": {
            "Inbox": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
            "Feed": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "InboxAccess": {
                "Type": "AWS::SQS::QueuePolicy",
                "Properties": {
                    "Queues": [{"Ref": "Inbox"}],
                    "PolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "sns.amazonaws.com"},
                            "Action": "sqs:SendMessage",
                            "Resource": {"Fn::GetAtt": ["Inbox", "Arn"]},
                            "Condition": {"ArnEquals": {"aws:SourceArn": {"Ref": "Feed"}}},
                        }],
                    },
                },
            },
            "Link": {
                "Type": "AWS::SNS::Subscription",
                "DependsOn": "InboxAccess",
                "Properties": {
                    "TopicArn": {"Ref": "Feed"},
                    "Protocol": "sqs",
                    "Endpoint": {"Fn::GetAtt": ["Inbox", "Arn"]},
                    "Region": {"Ref": "AWS::Region"},
                    "RawMessageDelivery": True,
                },
            },
        },
        "Outputs": {
            "LinkValue": {"Value": {"Fn::GetAtt": ["Link", attribute]}},
            "InboxUrl": {"Value": {"Ref": "Inbox"}},
            "InboxArn": {"Value": {"Fn::GetAtt": ["Inbox", "Arn"]}},
        },
    })


def _settled_rows(cf, stack_id: str, logical: str) -> list:
    """Every non-IN_PROGRESS status of one logical resource, oldest first."""
    events = [e for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in page["StackEvents"]]
    return [e["ResourceStatus"] for e in reversed(events)
            if e["LogicalResourceId"] == logical and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def _receive_one(sqs, url: str) -> list:
    """Long-poll the queue until a message arrives, bounded at 60 s."""
    end = time.monotonic() + 60
    while time.monotonic() < end:
        got = sqs.receive_message(QueueUrl=url, WaitTimeSeconds=10, MaxNumberOfMessages=10)
        if got.get("Messages"):
            return got["Messages"]
    raise AssertionError("no message reached the subscribed queue within 60s")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:eventing", "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """AWS::SNS::Subscription Region is write-only: a stack whose output reads it with Fn::GetAtt
    fails and rolls back, while the same subscription read through GetAtt Arn deploys and delivers.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")

    topic = ctx.unique_name("sim2real-xsvc-subreg-")
    queue = ctx.unique_name("sim2real-xsvc-subreg-q-")
    stack = ctx.unique_name("sim2real-xsvc-subreg-stack-")

    # Positive control: GetAtt on the read-only Arn.
    stack_id = _launch(ctx, cf, stack, _template(topic, queue, "Arn"))
    status = _stack_status(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"control create: expected CREATE_COMPLETE, got {status!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    sub_arn = out["LinkValue"]
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    seen = (attrs["Protocol"], attrs["Endpoint"] == out["InboxArn"], attrs["RawMessageDelivery"])
    assert seen == ("sqs", True, "true"), (
        f"subscription read back as (protocol, endpoint is the queue, raw) {seen!r}"
    )

    topic_arn = attrs["TopicArn"]
    body = f"region-write-only-{ctx.unique_name('m-')}"
    sns.publish(TopicArn=topic_arn, Message=body)
    bodies = [m["Body"] for m in _receive_one(sqs, out["InboxUrl"])]
    assert bodies == [body], f"the queue should hold the raw published body, got {bodies!r}"

    # The one change: the output reads Region instead of Arn.
    bad_stack = ctx.unique_name("sim2real-xsvc-subreg-bad-stack-")
    bad_topic = ctx.unique_name("sim2real-xsvc-subreg-bad-")
    bad_id = _launch(ctx, cf, bad_stack, _template(
        bad_topic, ctx.unique_name("sim2real-xsvc-subreg-bq-"), "Region"))
    status = _stack_status(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"GetAtt Region: expected ROLLBACK_COMPLETE, got {status!r}"
    outs = cf.describe_stacks(StackName=bad_id)["Stacks"][0].get("Outputs")
    assert outs is None, f"a rolled-back stack publishes no outputs, got {outs!r}"
    link_rows = _settled_rows(cf, bad_id, "Link")
    assert link_rows == ["CREATE_COMPLETE", "DELETE_COMPLETE"], (
        f"the subscription should be created and then rolled back, got {link_rows!r}"
    )
    left = [r["ResourceStatus"] for r in
            cf.list_stack_resources(StackName=bad_id)["StackResourceSummaries"]]
    assert set(left) == {"DELETE_COMPLETE"}, f"every resource should be rolled back, got {left!r}"
    bad_arn = topic_arn.rsplit(":", 1)[0] + ":" + bad_topic
    gone = _refusal(lambda: sns.get_topic_attributes(TopicArn=bad_arn))
    assert gone == ("NotFound", "Topic does not exist"), (
        f"the rolled-back topic must be deleted; GetTopicAttributes answered {gone!r}"
    )

    _drop_stack(cf, {"id": stack_id})
    gone = _refusal(lambda: sns.get_subscription_attributes(SubscriptionArn=sub_arn))
    assert gone == ("NotFound", "Subscription does not exist"), (
        f"stack delete must remove the subscription; GetSubscriptionAttributes answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
