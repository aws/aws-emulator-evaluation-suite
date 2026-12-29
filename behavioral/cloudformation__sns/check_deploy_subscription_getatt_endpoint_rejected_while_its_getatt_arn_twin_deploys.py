"""deploy-subscription-getatt-endpoint-rejected-while-its-getatt-arn-twin-deploys."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-getatt-endpoint-rejected-while-its-getatt-arn-twin-deploys"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific ----

_MAILBOX = "success@simulator.amazonses.com"
_TOPIC_GONE = ("NotFound", "Topic does not exist")
_SUB_ID = r":[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _template(topic_name, attribute):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Alerts": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "Inbox": {"Type": "AWS::SNS::Subscription", "Properties": {
                "TopicArn": {"Ref": "Alerts"},
                "Protocol": "email",
                "Endpoint": _MAILBOX,
            }},
        },
        "Outputs": {"InboxValue": {"Value": {"Fn::GetAtt": ["Inbox", attribute]}}},
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Endpoint is not an Fn::GetAtt attribute of AWS::SNS::Subscription: a stack reading it rolls
    back naming the attribute and deleting its topic and subscription; the GetAtt Arn twin deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-subscription.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")

    # Positive control: the same template reading Arn deploys and serves the subscription ARN.
    good_stack = ctx.unique_name("sim2real-xsvc-subgetatt-ok-")
    good_topic = ctx.unique_name("sim2real-xsvc-subgetatt-okt-")
    good_id = create_stack(ctx, cf, good_stack, _template(good_topic, "Arn"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"the GetAtt Arn stack ended {status!r}"
    partition = good_id.split(":")[1]
    good_topic_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{good_topic}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])}
    sub_arn = outputs.get("InboxValue", "")
    assert re.fullmatch(re.escape(good_topic_arn) + _SUB_ID, sub_arn), (
        f"GetAtt Inbox.Arn gave {sub_arn!r}, expected a subscription ARN under {good_topic_arn!r}"
    )
    attrs = sns.get_subscription_attributes(SubscriptionArn=sub_arn)["Attributes"]
    got = (attrs.get("TopicArn"), attrs.get("Endpoint"))
    assert got == (good_topic_arn, _MAILBOX), f"the GetAtt Arn subscription reads {got!r}"

    # The one change: GetAtt names Endpoint, a property the type does not return.
    bad_stack = ctx.unique_name("sim2real-xsvc-subgetatt-bad-")
    bad_topic = ctx.unique_name("sim2real-xsvc-subgetatt-badt-")
    bad_topic_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{bad_topic}"
    bad_id = create_stack(ctx, cf, bad_stack, _template(bad_topic, "Endpoint"))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"the GetAtt Endpoint stack ended {status!r}"
    events = stack_events(cf, bad_id)
    # The stack's own ROLLBACK_IN_PROGRESS row names the refused attribute and the resource type.
    reasons = [e.get("ResourceStatusReason") or "" for e in events
               if e.get("PhysicalResourceId") == bad_id
               and e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"]
    named = [all(term in r for term in ("Endpoint", "AWS::SNS::Subscription")) for r in reasons]
    assert named == [True], f"the rollback reason does not name the attribute: {reasons!r}"
    decisive = [(e["LogicalResourceId"], e["ResourceStatus"]) for e in events
                if e["LogicalResourceId"] in ("Alerts", "Inbox")
                and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    want = [("Alerts", "CREATE_COMPLETE"), ("Inbox", "CREATE_COMPLETE"),
            ("Inbox", "DELETE_COMPLETE"), ("Alerts", "DELETE_COMPLETE")]
    assert decisive == want, f"resource rows of the refused stack {decisive!r}, expected {want!r}"
    bad_outputs = cf.describe_stacks(StackName=bad_id)["Stacks"][0].get("Outputs")
    assert bad_outputs is None, f"the rolled-back stack serves outputs {bad_outputs!r}"
    until_raises(lambda: sns.get_topic_attributes(TopicArn=bad_topic_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=bad_topic_arn), *_TOPIC_GONE)

    delete_stack(cf, good_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=good_topic_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=good_topic_arn), *_TOPIC_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
