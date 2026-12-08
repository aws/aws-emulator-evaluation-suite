"""deploy-ssmquicksetup-lifecycle-automation-runbook-without-execution-mode-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ssmquicksetup-lifecycle-automation-runbook-without-execution-mode-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

# The handler's refusal, with the request id and attempt count masked.
_REFUSED = (
    'Parameter "ExecutionMode" is not defined in the document. '
    "(Service: Ssm, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "GeneralServiceException",
)


def _automation_content(declare_mode):
    """Automation content stamping the event into a parameter; ``declare_mode`` adds ExecutionMode."""
    params = {
        "AutomationAssumeRole": {"type": "String"},
        "TargetParameter": {"type": "String"},
    }
    value = "ran"
    if declare_mode:
        params["ExecutionMode"] = {"type": "String", "default": "none"}
        value = "{{ ExecutionMode }}"
    return {
        "schemaVersion": "0.3",
        "description": "Stamps the lifecycle event into a String parameter.",
        "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": params,
        "mainSteps": [{
            "name": "Stamp",
            "action": "aws:executeAwsApi",
            "inputs": {"Service": "ssm", "Api": "PutParameter", "Name": "{{ TargetParameter }}",
                       "Value": value, "Type": "String", "Overwrite": True},
        }],
    }


def _stack_body(document_name, target, resource_key, declare_mode):
    target_arn = {"Fn::Sub": (
        "arn:${AWS::Partition}:ssm:${AWS::Region}:${AWS::AccountId}:parameter/" + target
    )}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "StampRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "stamp", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "ssm:PutParameter",
                        "Resource": target_arn}]}}],
            }},
            "StampDocument": {"Type": "AWS::SSM::Document", "Properties": {
                "Name": document_name, "DocumentType": "Automation", "DocumentFormat": "JSON",
                "Content": _automation_content(declare_mode),
            }},
            "Automation": {"Type": "AWS::SSMQuickSetup::LifecycleAutomation", "Properties": {
                "AutomationDocument": {"Ref": "StampDocument"},
                "ResourceKey": resource_key,
                "AutomationParameters": {
                    "AutomationAssumeRole": [{"Fn::GetAtt": ["StampRole", "Arn"]}],
                    "TargetParameter": [target],
                },
            }},
        },
        "Outputs": {"AutomationRef": {"Value": {"Ref": "Automation"}}},
    })


def _read_parameter(ssm, name):
    """The parameter's value, or None when it does not exist."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _drop_parameter(ssm, name):
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _document_associations(ssm, document_name):
    """Association ids of ``document_name`` across every page of ListAssociations."""
    rows = paginate(ssm, "list_associations", "Associations",
                    AssociationFilterList=[{"key": "Name", "value": document_name}])
    return [r["AssociationId"] for r in rows if r.get("Name") == document_name]


_RUNNING = frozenset({"Pending", "InProgress", "Waiting", "Cancelling"})


def _runbook_runs(ssm, document_name):
    """Status of every Automation execution of ``document_name``, across every page."""
    rows = paginate(ssm, "describe_automation_executions", "AutomationExecutionMetadataList",
                    Filters=[{"Key": "DocumentNamePrefix", "Values": [document_name]}])
    return [r.get("AutomationExecutionStatus") for r in rows
            if r.get("DocumentName") == document_name]


def _hold_absent(read, window_s):
    """Read every 2 s for ``window_s`` and fail on the first read that is not ``(None, [])``."""
    deadline = time.monotonic() + window_s
    while True:
        found = read()
        assert found == (None, []), f"refused runbook (parameter, runs) became {found!r}"
        if time.monotonic() > deadline:
            return
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A LifecycleAutomation whose runbook does not declare ExecutionMode fails and rolls back.

    The handler names the parameter, no association or run exists, and the same stack whose
    runbook declares ExecutionMode deploys and runs it with Create.
    """
    cf = ctx.client("cloudformation")
    ssm = ctx.client("ssm")

    # Positive control: the runbook declares ExecutionMode, nothing else differs.
    ok_stack = ctx.unique_name("sim2real-qslcaneg-ok-")
    ok_doc = ctx.unique_name("sim2real-qslcaneg-okdoc-")
    ok_target = ctx.unique_name("sim2real-qslcaneg-okp-")
    ctx.on_cleanup(lambda: _drop_parameter(ssm, ok_target))
    ok_id = create_stack(ctx, cf, ok_stack, _stack_body(ok_doc, ok_target, ok_stack, True),
                         Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, ok_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    deployed_at = time.monotonic()
    ok_ref = stack_outputs(cf, ok_id)["AutomationRef"]
    listed = until(ctx, lambda: _document_associations(ssm, ok_doc), bool)
    assert listed == [ok_ref], f"control runbook associations {listed!r}, Ref {ok_ref!r}"
    stamped = until(ctx, lambda: _read_parameter(ssm, ok_target), lambda v: v is not None)
    assert stamped == "Create", f"control runbook stamped {stamped!r}"
    run_latency_s = time.monotonic() - deployed_at
    ok_runs = until(ctx, lambda: _runbook_runs(ssm, ok_doc),
                    lambda r: bool(r) and not _RUNNING.intersection(r))
    assert ok_runs == ["Success"], f"control runbook executions {ok_runs!r}"

    bad_stack = ctx.unique_name("sim2real-qslcaneg-bad-")
    bad_doc = ctx.unique_name("sim2real-qslcaneg-baddoc-")
    bad_target = ctx.unique_name("sim2real-qslcaneg-badp-")
    ctx.on_cleanup(lambda: _drop_parameter(ssm, bad_target))
    bad_id = create_stack(ctx, cf, bad_stack, _stack_body(bad_doc, bad_target, bad_stack, False),
                          Capabilities=["CAPABILITY_IAM"])
    status = wait_stack(cf, bad_id, timeout_s=600.0)
    assert status == "ROLLBACK_COMPLETE", f"stack with the undeclared mode ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation rather than the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Automation")
    got = handler_reason(reason, ctx.account, bad_stack, bad_doc, bad_target)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"

    # Effect absent: the refused create leaves no association of the runbook once it settles.
    leftover = until(ctx, lambda: _document_associations(ssm, bad_doc), lambda a: a == [])
    assert leftover == [], f"the refused runbook still has associations {leftover!r}"
    # Absence window: three times the control's measured create-to-run latency, so a run the
    # target started before rolling back has had time to write the parameter or list its run.
    _hold_absent(lambda: (_read_parameter(ssm, bad_target), _runbook_runs(ssm, bad_doc)),
                 max(3 * run_latency_s, 20.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
