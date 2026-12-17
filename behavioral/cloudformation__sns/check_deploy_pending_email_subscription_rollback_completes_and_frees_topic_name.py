"""deploy-pending-email-subscription-rollback-completes-and-frees-topic-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-pending-email-subscription-rollback-completes-and-frees-topic-name"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_FINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_STACK_ARN = (r"arn:aws[a-z-]*:cloudformation:{region}:\d{{12}}:stack/{name}/"
              r"[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}")


def _await(cf, stack_id, wanted, budget_s):
    """Poll DescribeStacks every 2 s until the status is one of ``wanted``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cf, stack_id, budget_s):
    """DeleteStack by id after any create settles; raise unless DELETE_COMPLETE."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _await(cf, stack_id, _FINAL, budget_s)
    cf.delete_stack(StackName=stack_id)
    status = _await(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _launch(ctx, cf, name, body, budget_s):
    """CreateStack tagged with its name, its delete registered before the call; return StackId."""
    held = {}
    ctx.on_cleanup(lambda: held.get("id") and _drop_stack(cf, held["id"], budget_s))
    held["id"] = cf.create_stack(StackName=name, TemplateBody=body,
                                 Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    assert re.fullmatch(_STACK_ARN.format(region=ctx.region, name=name), held["id"]), held["id"]
    return held["id"]


def _template(topic, address):
    """A topic, a pending email subscription, then a wait condition created after the subscription."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic}},
            "Mail": {"Type": "AWS::SNS::Subscription", "Properties": {
                "TopicArn": {"Ref": "Topic"}, "Protocol": "email", "Endpoint": address}},
            "Gate": {"Type": "AWS::CloudFormation::WaitCondition", "DependsOn": "Mail",
                     "CreationPolicy": {"ResourceSignal": {"Count": 1, "Timeout": "PT15M"}}},
        },
    })


def _signal_gate(ctx, cf, stack_id, status, budget_s):
    """Once the wait condition is CREATE_IN_PROGRESS, send it one ``status`` signal."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = {r["LogicalResourceId"]: r["ResourceStatus"]
                for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]}
        if rows.get("Gate") == "CREATE_IN_PROGRESS":
            break
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if stack != "CREATE_IN_PROGRESS" or time.monotonic() > deadline:
            raise AssertionError(f"wait condition never waited: stack {stack!r}, resources {rows!r}")
        time.sleep(2)
    cf.signal_resource(StackName=stack_id, LogicalResourceId="Gate",
                       UniqueId=ctx.unique_name("sig-"), Status=status)


def _decisive(cf, stack_id):
    """``(logical id, status)`` of every settled resource event, oldest first."""
    rows = [(e["LogicalResourceId"], e["ResourceStatus"])
            for p in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for e in p["StackEvents"]
            if e["LogicalResourceId"] != e["StackName"]
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    return rows[::-1]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FAILURE signal to a later wait condition rolls a pending email subscription and topic back.

    The stack ends ROLLBACK_COMPLETE, not ROLLBACK_FAILED, the topic is gone, and a second stack
    with the same TopicName whose wait condition gets SUCCESS completes with only its own subscription.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-delete-subscription-topic.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    budget = max(120.0, (ctx.time_left() or 900.0) / 4)
    topic = ctx.unique_name("sim2real-cfnrb-t-")
    address = f"{ctx.unique_name('rollback-')}@example.com"

    bad_id = _launch(ctx, cf, ctx.unique_name("sim2real-cfnrb-bad-"),
                     _template(topic, address), budget)
    _signal_gate(ctx, cf, bad_id, "FAILURE", budget)
    status = _await(cf, bad_id, _FINAL, budget)
    rows = _decisive(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"stack ended {status!r}: {rows!r}"
    want = [("Topic", "CREATE_COMPLETE"), ("Mail", "CREATE_COMPLETE"), ("Gate", "CREATE_FAILED"),
            ("Gate", "DELETE_COMPLETE"), ("Mail", "DELETE_COMPLETE"), ("Topic", "DELETE_COMPLETE")]
    assert rows == want, f"resource events {rows!r}"
    topic_arn = f"arn:{bad_id.split(':')[1]}:sns:{ctx.region}:{ctx.account}:{topic}"
    try:
        sns.get_topic_attributes(TopicArn=topic_arn)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"rolled-back topic {topic} still answers")
    assert gone == ("NotFound", "Topic does not exist"), f"rolled-back topic read {gone!r}"

    # Control: the same template reusing the TopicName, its wait condition signalled SUCCESS.
    second = f"{ctx.unique_name('rollback-')}@example.com"
    good_id = _launch(ctx, cf, ctx.unique_name("sim2real-cfnrb-good-"),
                      _template(topic, second), budget)
    _signal_gate(ctx, cf, good_id, "SUCCESS", budget)
    status = _await(cf, good_id, _FINAL, budget)
    assert status == "CREATE_COMPLETE", f"stack reusing the TopicName ended {status!r}"
    phys = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cf.describe_stack_resources(StackName=good_id)["StackResources"]}
    assert phys.get("Topic") == topic_arn, f"reused topic id {phys.get('Topic')!r}"
    got = sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["TopicArn"]
    assert got == topic_arn, f"recreated topic reads {got!r}"
    # The recreated topic carries only its own pending subscription, never the rolled-back one.
    deadline = time.monotonic() + 90
    while True:
        listed = [(x["SubscriptionArn"], x["Protocol"], x["Endpoint"])
                  for p in sns.get_paginator("list_subscriptions_by_topic").paginate(
                      TopicArn=topic_arn)
                  for x in p["Subscriptions"]]
        if listed or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert listed == [("PendingConfirmation", "email", second)], f"recreated topic lists {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
