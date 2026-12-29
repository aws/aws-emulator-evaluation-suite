"""deploy-subscription-declared-arn-is-not-applied-and-getatt-serves-the-minted-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-subscription-declared-arn-is-not-applied-and-getatt-serves-the-minted-arn"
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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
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


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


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

# The SES mailbox simulator accepts the confirmation mail; the subscription stays pending.
_MAILBOX = "success@simulator.amazonses.com"
_UNUSED_ID = "0f0e0d0c-0b0a-4909-8807-060504030201"
_TOPIC_GONE = ("NotFound", "Topic does not exist")


def _template(topic_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Outbox": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "Mailer": {"Type": "AWS::SNS::Subscription", "Properties": {
                "TopicArn": {"Ref": "Outbox"},
                "Protocol": "email",
                "Endpoint": _MAILBOX,
                # A subscription ARN under the same topic that SNS never minted.
                "Arn": {"Fn::Sub": "${Outbox}:" + _UNUSED_ID},
            }},
        },
        "Outputs": {
            "MailerArn": {"Value": {"Fn::GetAtt": ["Mailer", "Arn"]}},
            "MailerRef": {"Value": {"Ref": "Mailer"}},
            "OutboxRef": {"Value": {"Ref": "Outbox"}},
        },
    })


def _subscriptions(sns, topic_arn):
    return [(s["SubscriptionArn"], s["Protocol"], s["Endpoint"]) for s in paginate(
        sns, "list_subscriptions_by_topic", "Subscriptions", TopicArn=topic_arn)]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::Subscription's Arn is read-only: an Arn the template declares is not applied, and
    Fn::GetAtt Arn, Ref and the physical id carry the subscription ARN SNS minted under the topic.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-subscription.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-subarnro-")
    topic_name = ctx.unique_name("sim2real-xsvc-subarnro-t-")

    stack_id = create_stack(ctx, cf, stack, _template(topic_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    topic_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{topic_name}"
    declared = f"{topic_arn}:{_UNUSED_ID}"
    out = stack_outputs(cf, stack_id)
    assert out["OutboxRef"] == topic_arn, f"Ref Outbox {out['OutboxRef']!r}, expected {topic_arn!r}"
    minted = out["MailerArn"]
    assert minted != declared, f"GetAtt Mailer.Arn returned the declared Arn {declared!r}"
    prefix = f"{topic_arn}:"
    suffix = minted[len(prefix):]
    assert minted.startswith(prefix) and len(suffix) == 36 and suffix.count("-") == 4, (
        f"GetAtt Mailer.Arn {minted!r} is not a subscription ARN under {topic_arn!r}"
    )
    assert out["MailerRef"] == minted, f"Ref Mailer {out['MailerRef']!r} != GetAtt Arn {minted!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Mailer")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == minted, f"physical id {physical!r} != GetAtt Arn {minted!r}"

    # SNS serves the minted ARN and knows no declared one; an unconfirmed subscription lists
    # under the topic as PendingConfirmation rather than by its ARN.
    attrs = sns.get_subscription_attributes(SubscriptionArn=minted)["Attributes"]
    got = {k: attrs.get(k) for k in ("SubscriptionArn", "TopicArn", "Protocol", "Endpoint",
                                      "PendingConfirmation")}
    want = {"SubscriptionArn": minted, "TopicArn": topic_arn, "Protocol": "email",
            "Endpoint": _MAILBOX, "PendingConfirmation": "true"}
    assert got == want, f"GetSubscriptionAttributes read {got!r}, expected {want!r}"
    listed = until(lambda: _subscriptions(sns, topic_arn), bool)
    assert listed == [("PendingConfirmation", "email", _MAILBOX)], (
        f"the topic lists {listed!r}, expected one pending email subscription to {_MAILBOX!r}"
    )
    expect_error(lambda: sns.get_subscription_attributes(SubscriptionArn=declared),
                 "NotFound", "Subscription does not exist")

    delete_stack(cf, stack_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=topic_arn), *_TOPIC_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
