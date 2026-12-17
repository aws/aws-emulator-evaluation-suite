"""deploy-cloudformation-pipe-name-change-replaces-the-pipe."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cloudformation-pipe-name-change-replaces-the-pipe"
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


def _pipe_names(pipes, **filters):
    return sorted(p["Name"] for p in paginate(pipes, "list_pipes", "Pipes", **filters))


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming an AWS::Pipes::Pipe in a stack update replaces it: Pipes then holds a new pipe
    under the new name reading the same source, and the pipe under the old name is gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-pipes-pipe.html
    """
    cf = ctx.client("cloudformation")
    pipes = ctx.client("pipes")
    stack = ctx.unique_name("sim2real-xsvc-cfnpipe-rename-")
    before = ctx.unique_name("sim2real-xsvc-pipe-before-")
    after = ctx.unique_name("sim2real-xsvc-pipe-after-")

    stack_id = create_stack(ctx, cf, stack, _template(before, "FirstSource"),
                            Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    assert out["PipeRef"] == before, f"Ref of the pipe is {out['PipeRef']!r}, expected {before!r}"
    first = pipes.describe_pipe(Name=before)
    assert (first["Source"], first["Target"], first["CurrentState"]) == (
        out["FirstSourceArn"], out["SinkArn"], "STOPPED"), (
        f"templated pipe reads Source/Target/State "
        f"{(first['Source'], first['Target'], first['CurrentState'])!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(after, "FirstSource"),
                    Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx))
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Pipe')!r}"
    )
    out = stack_outputs(cf, stack_id)
    want_arn = f"arn:{partition}:pipes:{ctx.region}:{ctx.account}:pipe/{after}"
    assert (out["PipeRef"], out["PipeArn"]) == (after, want_arn), (
        f"after the rename Ref/GetAtt Arn are {(out['PipeRef'], out['PipeArn'])!r}"
    )
    assert _pipe_names(pipes, NamePrefix=after) == [after], "ListPipes does not list the new pipe"
    second = pipes.describe_pipe(Name=after)
    assert (second["Arn"], second["Source"], second["Target"]) == (
        want_arn, out["FirstSourceArn"], out["SinkArn"]), (
        f"the replacement reads Arn/Source/Target "
        f"{(second['Arn'], second['Source'], second['Target'])!r}"
    )

    # Replacement, not an in-place rename: the old pipe is deleted in the update's cleanup.
    until_raises(lambda: pipes.describe_pipe(Name=before), timeout_s=_budget(ctx, cap_s=120.0))
    expect_error(lambda: pipes.describe_pipe(Name=before), *_missing(before))
    assert _pipe_names(pipes, NamePrefix=before) == [], "ListPipes still lists the old name"

    delete_stack(cf, stack_id)
    until_raises(lambda: pipes.describe_pipe(Name=after), timeout_s=_budget(ctx, 30.0, 120.0))
    expect_error(lambda: pipes.describe_pipe(Name=after), *_missing(after))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
