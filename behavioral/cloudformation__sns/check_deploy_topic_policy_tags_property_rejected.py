"""deploy-topic-policy-tags-property-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-policy-tags-property-rejected"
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

_STATEMENT_SID = "sim2real-same-account-publish"
_NO_TOPIC = ("NotFound", "Topic does not exist")


def _body(topic_name, label_policy):
    """A topic and the TopicPolicy granting this account Publish; optionally Tags on the policy."""
    access = {
        "Topics": [{"Ref": "Channel"}],
        "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
                "Sid": _STATEMENT_SID,
                "Effect": "Allow",
                "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                "Action": "sns:Publish",
                "Resource": {"Ref": "Channel"},
            }],
        },
    }
    if label_policy:
        access["Tags"] = [{"Key": "sim2real-part", "Value": "access"}]
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Channel": {"Type": "AWS::SNS::Topic", "Properties": {
                "TopicName": topic_name,
                "Tags": [{"Key": "sim2real-part", "Value": "channel"}],
            }},
            "Access": {"Type": "AWS::SNS::TopicPolicy", "Properties": access},
        },
        "Outputs": {"ChannelArn": {"Value": {"Ref": "Channel"}}},
    })


def _sids(sns, topic_arn):
    doc = json.loads(sns.get_topic_attributes(TopicArn=topic_arn)["Attributes"]["Policy"])
    return [s.get("Sid") for s in doc["Statement"]]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::SNS::TopicPolicy is not taggable: Tags on it fail property validation and nothing is
    provisioned, while the same template without them attaches the policy to its topic.
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")

    # Control: the identical template, the policy untagged.
    ok_topic = ctx.unique_name("sim2real-xsvc-tptag-ok-")
    ok_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-tptag-okstk-"),
                         _body(ok_topic, label_policy=False))
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"untagged policy stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    partition = ok_id.split(":")[1]
    ok_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{ok_topic}"
    out = stack_outputs(cf, ok_id)
    assert out["ChannelArn"] == ok_arn, f"Ref Channel is {out['ChannelArn']!r}, expected {ok_arn!r}"
    listed = until(lambda: [t["TopicArn"] for t in paginate(sns, "list_topics", "Topics")
                            if t["TopicArn"] == ok_arn], bool)
    assert listed == [ok_arn], f"ListTopics shows {listed!r} for the control topic"
    sids = until(lambda: _sids(sns, ok_arn), lambda s: _STATEMENT_SID in s)
    assert sids == [_STATEMENT_SID], f"the control topic's policy statements are {sids!r}"

    # The one change: the TopicPolicy carries Tags.
    bad_topic = ctx.unique_name("sim2real-xsvc-tptag-bad-")
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-tptag-badstk-"),
                          _body(bad_topic, label_policy=True))
    status = wait_stack(cf, bad_id)
    # The reason column is free text; the path is what names the refused property.
    rows = [(r[0], r[1], r[2], r[3], r[5]) for r in validation_rows(cf, bad_id)]
    assert (status, rows) == ("ROLLBACK_COMPLETE", [(
        "Access", "PROPERTY_VALIDATION", "FAILED", "FAIL", "/Resources/Access/Properties/Tags",
    )]), f"tagged policy stack ended {status!r} with validation rows {rows!r}"
    left = paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=bad_id)
    assert left == [], f"a stack refused in validation provisions nothing, it lists {left!r}"
    bad_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{bad_topic}"
    expect_error(lambda: sns.get_topic_attributes(TopicArn=bad_arn), *_NO_TOPIC)

    delete_stack(cf, ok_id)
    until_raises(lambda: sns.get_topic_attributes(TopicArn=ok_arn))
    expect_error(lambda: sns.get_topic_attributes(TopicArn=ok_arn), *_NO_TOPIC)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
