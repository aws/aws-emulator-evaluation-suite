"""deploy-cloudformation-pipe-source-change-on-custom-name-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudformation-pipe-source-change-on-custom-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "pipes"]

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


def _template(pipe_name, source_logical):
    """Two source queues, a target queue, the pipe's role and one STOPPED pipe reading one source."""
    queue_arns = [{"Fn::GetAtt": [q, "Arn"]} for q in ("FirstSource", "SecondSource", "Sink")]
    pipe = {
        "RoleArn": {"Fn::GetAtt": ["PipeRole", "Arn"]},
        "Source": {"Fn::GetAtt": [source_logical, "Arn"]},
        "Target": {"Fn::GetAtt": ["Sink", "Arn"]},
        "DesiredState": "STOPPED",
        "Description": "sim2real create-only property replacement",
    }
    if pipe_name is not None:
        pipe["Name"] = pipe_name
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FirstSource": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "SecondSource": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "Sink": {"Type": "AWS::SQS::Queue", "Properties": {}},
            "PipeRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "pipes.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "queues", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow", "Resource": queue_arns[:2], "Action": [
                            "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"]},
                        {"Effect": "Allow", "Resource": queue_arns[2], "Action": "sqs:SendMessage"},
                    ]}}],
            }},
            "Pipe": {"Type": "AWS::Pipes::Pipe", "Properties": pipe},
        },
        "Outputs": {
            "PipeRef": {"Value": {"Ref": "Pipe"}},
            "PipeArn": {"Value": {"Fn::GetAtt": ["Pipe", "Arn"]}},
            "FirstSourceArn": {"Value": queue_arns[0]},
            "SecondSourceArn": {"Value": queue_arns[1]},
            "SinkArn": {"Value": queue_arns[2]},
        },
    })


def _budget(ctx, reserve_s=120.0, cap_s=480.0):
    """A stack wait that leaves the rest of the check its time."""
    left = ctx.time_left()
    return cap_s if left is None else max(60.0, min(cap_s, left - reserve_s))


def _missing(name):
    """The exact refusal DescribePipe gives for a pipe name Pipes does not hold."""
    return "NotFoundException", f"Pipe {name} does not exist."


def wait_change_set(cf, stack_id, name, timeout_s):
    """Poll DescribeChangeSet every 2 s until its Status is CREATE_COMPLETE or FAILED; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        desc = cf.describe_change_set(StackName=stack_id, ChangeSetName=name)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


def _planned_changes(desc):
    """Each planned resource change as (logical id, action, replacement, [(attribute, name,
    requires recreation)]), so the plan's cause is read from its structure, not its wording."""
    rows = []
    for change in desc.get("Changes", []):
        rc = change["ResourceChange"]
        targets = sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                          d["Target"].get("RequiresRecreation")) for d in rc.get("Details", []))
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), targets))
    return sorted(rows)


def _pipe_names(pipes, **filters):
    return sorted(p["Name"] for p in paginate(pipes, "list_pipes", "Pipes", **filters))


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Source is create-only on AWS::Pipes::Pipe: a Source change is planned as a replacement, so
    on a custom-named pipe it fails and rolls back to the untouched pipe, while with a generated
    name it replaces the pipe with one reading the new queue and deletes the old one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pipes-pipe.html
    """
    cf = ctx.client("cloudformation")
    pipes = ctx.client("pipes")
    stack = ctx.unique_name("sim2real-xsvc-cfnpipe-resource-")
    named = ctx.unique_name("sim2real-xsvc-pipe-fixed-")

    stack_id = create_stack(ctx, cf, stack, _template(named, "FirstSource"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    first_src, second_src = out["FirstSourceArn"], out["SecondSourceArn"]
    original = pipes.describe_pipe(Name=named)
    assert original["Source"] == first_src, f"templated pipe reads Source {original['Source']!r}"

    # A replacement needs a second pipe under the same custom name, which cannot coexist.
    change_set = ctx.unique_name("sim2real-xsvc-pipe-srcmove-")
    cf.create_change_set(StackName=stack_id, ChangeSetName=change_set,
                         TemplateBody=_template(named, "SecondSource"),
                         Capabilities=["CAPABILITY_IAM"])
    planned = wait_change_set(cf, stack_id, change_set, _budget(ctx, cap_s=180.0))
    assert planned["Status"] == "CREATE_COMPLETE", (
        f"change set for the source move ended {planned['Status']!r}"
    )
    assert _planned_changes(planned) == [("Pipe", "Modify", "True", [
        ("Properties", "Source", "Always")])], (
        f"the source move plans {_planned_changes(planned)!r}"
    )
    cf.execute_change_set(StackName=stack_id, ChangeSetName=change_set)
    # The stack read CREATE_COMPLETE before the update, so only a later terminal status ends it.
    status = wait_stack(cf, stack_id, _TERMINAL - {"CREATE_COMPLETE"}, _budget(ctx))
    rows = decisive_rows(stack_events(cf, stack_id), "Pipe")
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"source change ended {status!r}: {rows!r}"
    assert ("Pipe", "UPDATE_FAILED") in rows, f"the pipe itself never failed its update: {rows!r}"
    kept = pipes.describe_pipe(Name=named)
    assert (kept["Arn"], kept["Source"], kept["CreationTime"]) == (
        original["Arn"], first_src, original["CreationTime"]), (
        f"after the rollback the pipe reads Arn/Source/CreationTime "
        f"{(kept['Arn'], kept['Source'], kept['CreationTime'])!r}"
    )
    assert _pipe_names(pipes, SourcePrefix=second_src) == [], (
        "a pipe reading the second queue exists after the refused update"
    )

    # Control: the same Source change without the custom name is applied as a replacement.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(None, "SecondSource"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx))
    assert status == "UPDATE_COMPLETE", (
        f"generated-name source change ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Pipe')!r}"
    )
    replacement = stack_outputs(cf, stack_id)["PipeRef"]
    assert replacement != named, f"the source change kept the pipe name {replacement!r}"
    assert _pipe_names(pipes, SourcePrefix=second_src) == [replacement], (
        "ListPipes by the second queue does not list exactly the replacement pipe"
    )
    fresh = pipes.describe_pipe(Name=replacement)
    assert (fresh["Source"], fresh["Target"]) == (second_src, out["SinkArn"]), (
        f"the replacement reads Source/Target {(fresh['Source'], fresh['Target'])!r}"
    )
    until_raises(lambda: pipes.describe_pipe(Name=named), timeout_s=_budget(ctx, cap_s=120.0))
    expect_error(lambda: pipes.describe_pipe(Name=named), *_missing(named))

    delete_stack(cf, stack_id)
    until_raises(lambda: pipes.describe_pipe(Name=replacement), timeout_s=_budget(ctx, 30.0, 120.0))
    expect_error(lambda: pipes.describe_pipe(Name=replacement), *_missing(replacement))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
