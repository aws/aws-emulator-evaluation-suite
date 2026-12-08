"""deploy-ssmquicksetup-lifecycle-automation-resource-key-change-replaces-association."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ssmquicksetup-lifecycle-automation-resource-key-change-replaces-association"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm", "ssm-quicksetup"]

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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_association_gone; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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


def expect_association_gone(ssm, association_id):
    """DescribeAssociation of a deleted id raises AssociationDoesNotExist.

    The message is graded by its fixed text around the id, which differs on every run.
    """
    try:
        found = ssm.describe_association(AssociationId=association_id)
    except ClientError as exc:
        code = exc.response["Error"].get("Code")
        message = exc.response["Error"].get("Message") or ""
        assert code == "AssociationDoesNotExist", f"deleted association answered {code!r}"
        assert message.startswith("Association ") and message.endswith(" does not exist."), (
            f"deleted association message {message!r}"
        )
        return
    raise AssertionError(f"a deleted association still describes: {found!r}")


# ---- Check-specific: the template, then run(). ----

_NAME_PREFIX = "AWS-QuickSetup-LifecycleAutomation-"


def _document():
    """Automation content that writes the lifecycle event into the parameter named Sink."""
    return {
        "schemaVersion": "0.3",
        "description": "Writes the lifecycle event of each run into the Sink parameter.",
        "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": {
            "AutomationAssumeRole": {"type": "String"},
            "Sink": {"type": "String"},
            "ExecutionMode": {"type": "String"},
        },
        "mainSteps": [{
            "name": "WriteEvent",
            "action": "aws:executeAwsApi",
            "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": "{{ Sink }}",
                       "Value": "{{ ExecutionMode }}", "Type": "String", "Overwrite": True},
        }],
    }


def _body(document_name, sink_prefix, sink, resource_key):
    sinks_arn = {"Fn::Sub": (
        "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter/" + sink_prefix + "*"
    )}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "WriterRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "write-sinks", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "ssm:PutParameter",
                        "Resource": sinks_arn}]}}],
            }},
            "EventDocument": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": document_name, "DocumentType": "Automation", "DocumentFormat": "JSON",
                "Content": _document(),
            }},
            "Hook": {"Type": "AWS::SSMQuickSetup::LifecycleAutomation", "Properties": {
                "AutomationDocument": {"Ref": "EventDocument"},
                "ResourceKey": resource_key,
                "AutomationParameters": {
                    "AutomationAssumeRole": [{"Fn::GetAtt": ["WriterRole", "Arn"]}],
                    "Sink": [sink],
                },
            }},
        },
        "Outputs": {"HookId": {"Value": {"Ref": "Hook"}}},
    })


def _sink_value(ssm, name):
    """The sink parameter's value, or None when nothing has written it."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _remove_sink(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _listed(ssm, document_name):
    """``{association id: association name}`` for the document, read across every page."""
    rows = paginate(ssm, "list_associations", "Associations",
                    AssociationFilterList=[{"key": "Name", "value": document_name}])
    return {r["AssociationId"]: r.get("AssociationName") for r in rows
            if r.get("Name") == document_name}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing a LifecycleAutomation's ResourceKey replaces its association with a new id and name.

    The new association runs its runbook with Create, the old one runs it with Delete and is gone.
    """
    cf = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    stack = ctx.unique_name("sim2real-qslcarep-")
    document = ctx.unique_name("sim2real-qslcarep-doc-")
    sink_prefix = ctx.unique_name("sim2real-qslcarep-sink-")
    old_sink, new_sink = f"{sink_prefix}-a", f"{sink_prefix}-b"
    old_key, new_key = f"{stack}-a", f"{stack}-b"

    ctx.on_cleanup(lambda: _remove_sink(ssm, old_sink))
    ctx.on_cleanup(lambda: _remove_sink(ssm, new_sink))
    stack_id = create_stack(ctx, cf, stack, _body(document, sink_prefix, old_sink, old_key),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    old_id = stack_outputs(cf, stack_id)["HookId"]
    before = until(ctx, lambda: _listed(ssm, document), bool)
    assert before == {old_id: _NAME_PREFIX + old_key}, f"before the change: {before!r}"
    wrote = until(ctx, lambda: _sink_value(ssm, old_sink), lambda v: v is not None)
    assert wrote == "Create", f"the first association's run wrote {wrote!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_body(document, sink_prefix, new_sink, new_key),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"key change ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    new_id = stack_outputs(cf, stack_id)["HookId"]
    assert new_id != old_id, f"a ResourceKey change kept the association id {old_id!r}"

    # Only the replacement is listed, and each association's runbook recorded its own event.
    after = until(ctx, lambda: _listed(ssm, document), lambda m: old_id not in m and bool(m))
    assert after == {new_id: _NAME_PREFIX + new_key}, f"after the change: {after!r}"
    sinks = until(ctx, lambda: (_sink_value(ssm, old_sink), _sink_value(ssm, new_sink)),
                  lambda s: s == ("Delete", "Create"))
    assert sinks == ("Delete", "Create"), f"(replaced, replacement) runs wrote {sinks!r}"
    until_raises(ctx, lambda: ssm.describe_association(AssociationId=old_id))
    expect_association_gone(ssm, old_id)
    live = ssm.describe_association(AssociationId=new_id)["AssociationDescription"]
    assert (live["Name"], live["Parameters"]["Sink"]) == (document, [new_sink]), (
        f"replacement association reads {live!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
