"""deploy-topic-inline-policy-topic-arn-change-replaces-it-onto-the-new-topic."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-topic-inline-policy-topic-arn-change-replaces-it-onto-the-new-topic"
GROUP = "deploy"
SERVICES = ["cloudformation", "sns"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0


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


# ---- Check-specific: the template, then run(). ----

_GRANT_SID = "GrantOwnAccountPublish"
_DEFAULT_SID = "__default_statement_ID"
_TOPIC_GONE = ("NotFound", "Topic does not exist")


def _template(first, second, target):
    """Two topics and one inline policy attached to the topic whose logical id is ``target``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "First": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": first}},
            "Second": {"Type": "AWS::SNS::Topic", "Properties": {"TopicName": second}},
            "Grant": {"Type": "AWS::SNS::TopicInlinePolicy", "Properties": {
                "TopicArn": {"Ref": target},
                "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Sid": _GRANT_SID, "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "sns:Publish", "Resource": {"Ref": target},
                }]},
            }},
        },
        "Outputs": {"GrantRef": {"Value": {"Ref": "Grant"}}},
    })


def _statements(sns, arn):
    """``[(Sid, Resource)]`` of the topic's current access policy, sorted."""
    doc = json.loads(sns.get_topic_attributes(TopicArn=arn)["Attributes"]["Policy"])
    return sorted((s.get("Sid"), s.get("Resource")) for s in doc["Statement"])


def _physical_id(cf, stack_id, logical):
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId=logical)[
        "StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """TopicArn of an AWS::SNS::TopicInlinePolicy is create-only: retargeting it replaces the policy,
    which then governs the new topic while the old topic falls back to its default policy.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-sns-topicinlinepolicy.html
    """
    cf = ctx.client("cloudformation")
    sns = ctx.client("sns")
    stack = ctx.unique_name("sim2real-xsvc-inlmove-")
    first = ctx.unique_name("sim2real-xsvc-inlmove-a-")
    second = ctx.unique_name("sim2real-xsvc-inlmove-b-")

    stack_id = create_stack(ctx, cf, stack, _template(first, second, "First"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    first_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{first}"
    second_arn = f"arn:{partition}:sns:{ctx.region}:{ctx.account}:{second}"
    listed = until(lambda: {t["TopicArn"] for t in paginate(sns, "list_topics", "Topics")},
                   lambda arns: {first_arn, second_arn} <= arns)
    assert {first_arn, second_arn} <= listed, f"ListTopics lacks the stack's topics: {listed!r}"

    ref = stack_outputs(cf, stack_id)["GrantRef"]
    assert ref == first_arn, f"Ref of the inline policy {ref!r}, expected the first topic {first_arn!r}"
    held = _physical_id(cf, stack_id, "Grant")
    assert held == first_arn, f"inline policy physical id {held!r}, expected {first_arn!r}"
    on_first = _statements(sns, first_arn)
    assert on_first == [(_GRANT_SID, first_arn)], f"first topic policy statements {on_first!r}"
    on_second = _statements(sns, second_arn)
    assert [sid for sid, _ in on_second] == [_DEFAULT_SID], (
        f"the untargeted topic should keep only its default statement, got {on_second!r}"
    )

    # The change set names the replacement before anything is touched.
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName="sim2real-retarget", ChangeSetType="UPDATE",
        TemplateBody=_template(first, second, "Second"),
    )["Id"]
    change_set = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                       lambda c: c["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert change_set["Status"] == "CREATE_COMPLETE", (
        f"change set ended {change_set['Status']!r}: {change_set.get('StatusReason')!r}"
    )
    changes = [c["ResourceChange"] for c in change_set["Changes"]]
    summary = sorted((c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes)
    assert summary == [("Grant", "Modify", "True")], f"change set resource changes {summary!r}"
    recreated = sorted(
        (d["Target"]["Name"], d["Target"]["RequiresRecreation"])
        for d in changes[0]["Details"] if d["Target"]["Attribute"] == "Properties"
    )
    assert ("TopicArn", "Always") in recreated, f"change set property details {recreated!r}"

    cf.execute_change_set(ChangeSetName=change_set_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"retargeting update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    moved = _physical_id(cf, stack_id, "Grant")
    assert moved == second_arn, f"after replacement the physical id is {moved!r}, expected {second_arn!r}"
    ref = stack_outputs(cf, stack_id)["GrantRef"]
    assert ref == second_arn, f"Ref after replacement {ref!r}, expected {second_arn!r}"

    # The old physical resource is deleted in the cleanup phase, after the new one is complete.
    events = stack_events(cf, stack_id)
    grant_rows = [(e.get("PhysicalResourceId"), e["ResourceStatus"]) for e in events
                  if e["LogicalResourceId"] == "Grant"
                  and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    assert grant_rows[-2:] == [(second_arn, "UPDATE_COMPLETE"), (first_arn, "DELETE_COMPLETE")], (
        f"inline policy decisive events {grant_rows!r}"
    )

    on_second = until(lambda: _statements(sns, second_arn),
                      lambda s: s == [(_GRANT_SID, second_arn)])
    assert on_second == [(_GRANT_SID, second_arn)], f"second topic policy statements {on_second!r}"
    on_first = until(lambda: _statements(sns, first_arn),
                     lambda s: [sid for sid, _ in s] == [_DEFAULT_SID])
    assert [sid for sid, _ in on_first] == [_DEFAULT_SID], (
        f"the old topic should fall back to its default statement, got {on_first!r}"
    )

    delete_stack(cf, stack_id)
    for arn in (first_arn, second_arn):
        until_raises(lambda a=arn: sns.get_topic_attributes(TopicArn=a))
        expect_error(lambda a=arn: sns.get_topic_attributes(TopicArn=a), *_TOPIC_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
