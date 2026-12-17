"""cfn-getatt-unknown-queue-attribute-in-a-parameter-value-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-getatt-unknown-queue-attribute-in-a-parameter-value-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sqs", "ssm"]

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
_STACK_ID = re.compile(r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/[^/]+/[0-9a-f-]{36}$")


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


def _budget(ctx, own_s, floor_s=30.0, margin_s=30.0):
    """A wait bounded by what is left of the check's own budget, never below ``floor_s``."""
    left = ctx.time_left()
    return own_s if left is None else max(floor_s, min(own_s, left - margin_s))


def _template(queue, param, value, output=None):
    doc = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue}},
            "Param": {"Type": "AWS::SSM::Parameter", "Properties": {
                "Name": param, "Type": "String", "Value": value}},
        },
    }
    if output is not None:
        doc["Outputs"] = {"Out": {"Value": output}}
    return json.dumps(doc)


_ATTR_REASON = re.compile(r"^Requested attribute (?P<attr>\S+) does not exist in schema for (?P<type>\S+)$")
_FAILED_ROOT = re.compile(
    r"^The following resource\(s\) failed to create: \[(?P<ids>[A-Za-z0-9, ]+)\]\. "
    r"Rollback requested by user\.$")
_OUTPUT_ROOT = re.compile(
    r"^Requested attribute (?P<attr>\S+) does not exist in schema for (?P<type>\S+)\. "
    r"Rollback requested by user\.$")
_NO_QUEUE = ("AWS.SimpleQueueService.NonExistentQueue", "The specified queue does not exist.")


def _rows(cf, stack_id):
    """``(logical id or <stack>, status, reason)`` of every decisive event, oldest first."""
    return [("<stack>" if e["PhysicalResourceId"] == stack_id else e["LogicalResourceId"],
             e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id)
            if not e["ResourceStatus"].endswith("_IN_PROGRESS")
            or e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"]


def _gone(ctx, sqs, ssm, queue, param):
    """Assert the queue and parameter the rolled-back stack named no longer exist."""
    deadline = time.monotonic() + _budget(ctx, 90.0)
    while True:  # a queue delete can take a moment to show in GetQueueUrl
        try:
            sqs.get_queue_url(QueueName=queue)
        except ClientError:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"queue {queue!r} still resolves after the rollback")
        time.sleep(2)
    expect_error(lambda: sqs.get_queue_url(QueueName=queue), *_NO_QUEUE)
    expect_error(lambda: ssm.get_parameter(Name=param), "ParameterNotFound", "")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt of an attribute AWS::SQS::Queue lacks, in a parameter Value or only in Outputs,
    passes ValidateTemplate and CreateStack, then fails and rolls back with neither resource left;
    the same template with the queue's Arn deploys and the parameter holds that ARN.
    """
    cf = ctx.client("cloudformation")
    sqs = ctx.client("sqs")
    ssm = ctx.client("ssm")
    bad = {"Fn::GetAtt": ["Queue", "NoSuchAttribute"]}
    arn = {"Fn::GetAtt": ["Queue", "Arn"]}

    # Control: the legal neighbour, the queue's Arn, in both places.
    queue, param = ctx.unique_name("sim2real-xsvc-gaq-"), ctx.unique_name("sim2real-xsvc-gap-")
    good = _template(queue, param, arn, arn)
    assert cf.validate_template(TemplateBody=good)["Parameters"] == [], "control validation"
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-gas-"), good)
    assert _STACK_ID.match(good_id), f"StackId has the wrong shape: {good_id!r}"
    status = wait_stack(cf, good_id, timeout_s=_budget(ctx, 300.0))
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    url = sqs.get_queue_url(QueueName=queue)["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])[
        "Attributes"]["QueueArn"]
    value = ssm.get_parameter(Name=param)["Parameter"]["Value"]
    assert value == queue_arn, f"control parameter holds {value!r}, the queue is {queue_arn!r}"
    out = cf.describe_stacks(StackName=good_id)["Stacks"][0]["Outputs"]
    assert [(o["OutputKey"], o["OutputValue"]) for o in out] == [("Out", queue_arn)], out

    # The unknown attribute inside the parameter's Value: the parameter fails, the stack rolls back.
    queue, param = ctx.unique_name("sim2real-xsvc-gaq-"), ctx.unique_name("sim2real-xsvc-gap-")
    template = _template(queue, param, bad)
    assert cf.validate_template(TemplateBody=template)["Parameters"] == [], "validation refused"
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-gas-"), template)
    assert _STACK_ID.match(stack_id), f"StackId has the wrong shape: {stack_id!r}"
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 300.0))
    assert status == "ROLLBACK_COMPLETE", f"stack ended {status!r}"
    rows = _rows(cf, stack_id)
    failed = [r[2] for r in rows if r[:2] == ("Param", "CREATE_FAILED")]
    assert len(failed) == 1 and _ATTR_REASON.match(failed[0] or ""), f"Param failure {rows!r}"
    m = _ATTR_REASON.match(failed[0])
    assert (m["attr"], m["type"]) == ("NoSuchAttribute", "AWS::SQS::Queue"), failed[0]
    roots = [r[2] for r in rows if r[:2] == ("<stack>", "ROLLBACK_IN_PROGRESS")]
    m = _FAILED_ROOT.match(roots[0] if len(roots) == 1 else "")
    assert m and "Param" in m["ids"].split(", "), f"stack rollback reason {roots!r}"
    assert rows[-1][:2] == ("<stack>", "ROLLBACK_COMPLETE"), f"last event {rows[-1]!r}"
    _gone(ctx, sqs, ssm, queue, param)

    # The unknown attribute only in Outputs: both resources build, then the stack rolls back.
    queue, param = ctx.unique_name("sim2real-xsvc-gaq-"), ctx.unique_name("sim2real-xsvc-gap-")
    template = _template(queue, param, "fixed", bad)
    assert cf.validate_template(TemplateBody=template)["Parameters"] == [], "validation refused"
    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-gas-"), template)
    status = wait_stack(cf, stack_id, timeout_s=_budget(ctx, 300.0))
    assert status == "ROLLBACK_COMPLETE", f"outputs-variant stack ended {status!r}"
    rows = _rows(cf, stack_id)
    built = sorted(r[0] for r in rows if r[1] == "CREATE_COMPLETE")
    assert built == ["Param", "Queue"], f"outputs variant built {built!r}: {rows!r}"
    roots = [r[2] for r in rows if r[:2] == ("<stack>", "ROLLBACK_IN_PROGRESS")]
    m = _OUTPUT_ROOT.match(roots[0] if len(roots) == 1 else "")
    assert m and (m["attr"], m["type"]) == ("NoSuchAttribute", "AWS::SQS::Queue"), (
        f"outputs-variant rollback reason {roots!r}")
    deleted = sorted(r[0] for r in rows if r[1] == "DELETE_COMPLETE")
    assert deleted == ["Param", "Queue"], f"outputs variant deleted {deleted!r}"
    _gone(ctx, sqs, ssm, queue, param)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
