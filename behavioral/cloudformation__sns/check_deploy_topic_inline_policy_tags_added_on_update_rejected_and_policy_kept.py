"""deploy-topic-inline-policy-tags-added-on-update-rejected-and-policy-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-inline-policy-tags-added-on-update-rejected-and-policy-kept"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the template, then run(). ----

_FIRST_SID = "sim2real-inline-first"
_SECOND_SID = "sim2real-inline-second"
_NO_TOPIC = ("NotFound", "Topic does not exist")


def _layout(topic_name, sid, labelled):
    """A topic with one TopicInlinePolicy whose statement carries ``sid``; Tags on it if labelled."""
    inline = {
        "TopicArn": {"Ref": "Board"},
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": sid,
                "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": "sns:GetTopicAttributes",
                "Resource": {"Ref": "Board"},
            }],
        },
    }
    if labelled:
        inline["Tags"] = [{"Key": "sim2real-layer", "Value": "inline"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Board": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": topic_name}},
            "Grant": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": inline},
        },
        "Outputs": {"GrantRef": {"Value": {"Ref": "Grant"}}},
    })


def _statement_ids(sns, topic_arn):
    doc = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    return [s.get("Sid") for s in doc["Statement"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update adding Tags to an AWS::SNS::TopicInlinePolicy fails property validation and leaves
    the policy as it was; the same update without Tags then replaces the statement in place.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    topic = ctx.unique_name("sim2real-xsvc-iptag-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-iptag-stk-"),
                            _layout(topic, _FIRST_SID, labelled=False))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    topic_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{topic}"
    ref = stack_outputs(cf, stack_id)["GrantRef"]
    assert ref == topic_arn, f"Ref of the inline policy is {ref!r}, expected the topic {topic_arn!r}"
    sids = until(lambda: _statement_ids(sns, topic_arn), lambda s: _FIRST_SID in s)
    assert sids == [_FIRST_SID], f"after create the topic's statements are {sids!r}"

    # The broken update: a new statement id plus Tags on the inline policy. Pre-deployment
    # validation does not catch it on update; the inline policy's own update fails, then rolls back.
    cf.update_stack(StackName=stack_id, TemplateBody=_layout(topic, _SECOND_SID, labelled=True))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"tagging update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"the update should not be refused by pre-deployment validation: {rows!r}"
    events = stack_events(cf, stack_id)
    begun = max(i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                and e["ResourceStatus"] == "UPDATE_IN_PROGRESS")
    rows = decisive_rows(events[begun:], "Board", "Grant")
    assert rows == [("Grant", "UPDATE_FAILED"), ("Grant", "UPDATE_COMPLETE")], (
        f"the tagging update's resource rows were {rows!r}"
    )
    sids = _statement_ids(sns, topic_arn)
    assert sids == [_FIRST_SID], f"a refused update must leave the statements, they read {sids!r}"

    # The identical update without Tags succeeds and swaps the statement on the same topic.
    cf.update_stack(StackName=stack_id, TemplateBody=_layout(topic, _SECOND_SID, labelled=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"untagged update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Grant')!r}"
    )
    sids = until(lambda: _statement_ids(sns, topic_arn), lambda s: _FIRST_SID not in s)
    assert sids == [_SECOND_SID], f"after the untagged update the statements are {sids!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=topic_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=topic_arn), *_NO_TOPIC)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
