"""deploy-pending-email-subscription-stack-deletes-cleanly-with-its-topic."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-pending-email-subscription-stack-deletes-cleanly-with-its-topic"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

_DONE = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _settle(cf, stack_id, wanted, budget_s):
    """Read DescribeStacks every 2 s until the status is one of ``wanted``; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_and_wait(cf, stack_id, budget_s):
    """DeleteStack by id and return the terminal delete status (DELETE_COMPLETE or DELETE_FAILED)."""
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return status
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(cf, stack_id, _DONE, budget_s)
    cf.delete_stack(StackName=stack_id)
    return _settle(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, budget_s)


def _cleanup_stack(cf, stack_id, budget_s):
    status = _delete_and_wait(cf, stack_id, budget_s)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack {stack_id} delete ended {status!r}")


def _poll_until(fn, done, budget_s):
    """Call ``fn()`` every 2 s until ``done(result)``; return the result (eventually consistent list)."""
    deadline = time.monotonic() + budget_s
    while True:
        result = fn()
        if done(result) or time.monotonic() > deadline:
            return result
        time.sleep(2)


def _sns_error(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected an error but the call answered {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack holding a topic and a never-confirmed email subscription completes and deletes cleanly.

    The subscription's physical id is its full ARN and SNS reports it pending; DeleteStack ends
    DELETE_COMPLETE with no DELETE_FAILED event and the topic gone.

    Reference: https://docs.aws.amazon.com/sns/latest/dg/sns-delete-subscription-topic.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    budget = max(120.0, (ctx.time_left() or 900.0) / 3)
    stack = ctx.unique_name("sim2real-cfnmail-")
    topic = ctx.unique_name("sim2real-cfnmail-t-")
    address = f"{ctx.unique_name('pending-')}@example.com"
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Topic": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic}},
            "Mail": {"Type": "AWS::SNS::Subscription", "Properties": {
                "TopicArn": {"Ref": "Topic"}, "Protocol": "email", "Endpoint": address}},
        },
        "Outputs": {"SubRef": {"Value": {"Ref": "Mail"}}, "TopicRef": {"Value": {"Ref": "Topic"}}},
    })
    made = {}
    ctx.on_cleanup(lambda: made.get("id") and _cleanup_stack(cf, made["id"], budget))
    made["id"] = stack_id = cf.create_stack(
        StackName=stack, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:cloudformation:{ctx.region}:\d{{12}}:stack/{stack}/{_UUID}",
                        stack_id), f"StackId {stack_id!r}"
    status = _settle(cf, stack_id, _DONE, budget)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"

    phys = {r["LogicalResourceId"]: r["PhysicalResourceId"]
            for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]}
    outs = {o["OutputKey"]: o["OutputValue"]
            for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    topic_arn = f"arn:{stack_id.split(':')[1]}:sns:{ctx.region}:{ctx.account}:{topic}"
    sub_arn = phys.get("Mail", "")
    assert re.fullmatch(rf"{re.escape(topic_arn)}:{_UUID}", sub_arn), f"subscription id {sub_arn!r}"
    assert (phys.get("Topic"), outs) == (topic_arn, {"SubRef": sub_arn, "TopicRef": topic_arn}), (
        f"topic id {phys.get('Topic')!r}, outputs {outs!r}"
    )

    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    got = {k: attrs.get(k) for k in ("TopicArn", "Protocol", "Endpoint", "PendingConfirmation",
                                     "SubscriptionArn")}
    assert got == {"TopicArn": topic_arn, "Protocol": "email", "Endpoint": address,
                   "PendingConfirmation": "true", "SubscriptionArn": sub_arn}, f"attributes {got!r}"
    listed = _poll_until(lambda: [
        (x["SubscriptionArn"], x["Protocol"], x["Endpoint"])
        for p in sns.get_paginator("list_subscriptions_by_topic").paginate(TopicArn=topic_arn)
        for x in p["Subscriptions"]], bool, 90.0)
    assert listed == [("PendingConfirmation", "email", address)], f"topic lists {listed!r}"

    status = _delete_and_wait(cf, stack_id, budget)
    events = [(e["LogicalResourceId"], e["ResourceStatus"])
              for p in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
              for e in p["StackEvents"] if e["ResourceStatus"] == "DELETE_FAILED"]
    assert (status, events) == ("DELETE_COMPLETE", []), f"delete ended {status!r}: {events!r}"
    deleted = {r["LogicalResourceId"]: r["ResourceStatus"]
               for r in cf.describe_stack_resources(StackName=stack_id)["StackResources"]}
    assert deleted == {"Mail": "DELETE_COMPLETE", "Topic": "DELETE_COMPLETE"}, (
        f"resources after delete {deleted!r}"
    )
    gone_topic = _sns_error(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    assert gone_topic == ("NotFound", "Topic does not exist"), f"topic read {gone_topic!r}"
    # SNS removes a deleted topic's subscriptions asynchronously and a pending one only expires,
    # so the subscription itself is not read here; the topic refuses its listing at once.
    gone_list = _sns_error(lambda: sns.list_subscriptions_by_topic(TopicArn=topic_arn))
    assert gone_list == ("NotFound", "Topic does not exist"), f"listing read {gone_list!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
