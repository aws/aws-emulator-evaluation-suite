"""deploy-lambda-function-name-conflict-rejected-by-validation-unless-disabled."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-function-name-conflict-rejected-by-validation-unless-disabled"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_OWNER_CODE = '''
def handler(event, context):
    return {"owner": "direct"}
'''
_STACK_CODE = "def handler(event, context):\n    return {'owner': 'stack'}\n"
_LOGICAL = "Clash"
_TYPE = "AWS::Lambda::Function"
# The handler's refusal names its error code as a structured trailer of the event reason.
_ALREADY_EXISTS = re.compile(r"HandlerErrorCode: AlreadyExists\)$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _stack_status(cfn, stack_id: str) -> str:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]


def _settled(cfn, stack_id: str, wait_s: float = 600.0) -> str:
    """Poll the stack until no operation is in progress; return that status."""
    stop = time.monotonic() + wait_s
    while True:
        status = _stack_status(cfn, stack_id)
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {status} after {wait_s}s")
        time.sleep(2)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait for DELETE_COMPLETE; any other end raises."""
    if _settled(cfn, stack_id) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settled(cfn, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final}")


def _launch(ctx, cfn, prefix: str, body: str, **extra) -> str:
    """CreateStack with its delete registered at once; returns the StackId."""
    stack_id = cfn.create_stack(StackName=ctx.unique_name(prefix), TemplateBody=body,
                                Tags=[{"Key": "sim2real", "Value": CHECK}], **extra)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    return stack_id


def _resource_trail(cfn, stack_id: str) -> list[tuple]:
    """``(status, reason)`` of every stack event for the function, oldest first."""
    rows: list[tuple] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend((e["ResourceStatus"], e.get("ResourceStatusReason"))
                    for e in page["StackEvents"] if e["LogicalResourceId"] == _LOGICAL)
    return rows[::-1]


def _validation_findings(cfn, stack_id: str) -> list[tuple]:
    """``(logical id, type, validation, status, mode)`` of each VALIDATION_ERROR operation event."""
    found: list[tuple] = []
    args = {"StackName": stack_id}
    while True:
        page = cfn.describe_events(**args)
        found.extend((e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
                      e.get("ValidationStatus"), e.get("ValidationFailureMode"))
                     for e in page["OperationEvents"] if e.get("EventType") == "VALIDATION_ERROR")
        if not page.get("NextToken"):
            return found
        args["NextToken"] = page["NextToken"]


def _owner(lam, name: str) -> dict:
    raw = lam.invoke(FunctionName=name, Payload=b"{}")
    assert "FunctionError" not in raw, f"the existing function errored: {raw['Payload'].read()!r}"
    return json.loads(raw["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStack declaring a Lambda function under a taken name fails pre-deployment validation
    before provisioning; with DisableValidation the Lambda handler is tried and refused instead.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    cfn = ctx.client("cloudformation")

    role = ctx.unique_name("sim2real-xsvc-clash-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    taken = ctx.unique_name("sim2real-xsvc-clash-")[:64]
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("owner.py", _OWNER_CODE)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{taken}"))
    made = None
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=taken, Runtime="python3.13", Role=role_arn, Handler="owner.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=10, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by Lambda yet.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            time.sleep(min(2 ** attempt, 10))
    assert made, "CreateFunction kept refusing the new execution role"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=taken),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=taken,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert _owner(lam, taken) == {"owner": "direct"}, "the existing function did not answer as itself"

    template = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {_LOGICAL: {"Type": _TYPE, "Properties": {
            "FunctionName": taken, "Runtime": "python3.13", "Handler": "index.handler",
            "Role": role_arn, "Code": {"ZipFile": _STACK_CODE},
        }}},
    })

    checked = _launch(ctx, cfn, "sim2real-xsvc-clash-on-", template)
    assert _settled(cfn, checked) == "ROLLBACK_COMPLETE", (
        f"the validated create ended {_stack_status(cfn, checked)!r}, expected 'ROLLBACK_COMPLETE'"
    )
    assert _resource_trail(cfn, checked) == [], (
        f"validation should stop the create before the function is provisioned; its events were "
        f"{_resource_trail(cfn, checked)!r}"
    )
    findings = _validation_findings(cfn, checked)
    assert findings == [(_LOGICAL, _TYPE, "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL")], (
        f"the validated create reported validation errors {findings!r}"
    )

    unchecked = _launch(ctx, cfn, "sim2real-xsvc-clash-off-", template, DisableValidation=True)
    assert _settled(cfn, unchecked) == "ROLLBACK_COMPLETE", (
        f"the unvalidated create ended {_stack_status(cfn, unchecked)!r}, expected 'ROLLBACK_COMPLETE'"
    )
    trail = _resource_trail(cfn, unchecked)
    statuses = [status for status, _ in trail]
    assert "CREATE_FAILED" in statuses and statuses[0] == "CREATE_IN_PROGRESS", (
        f"with validation disabled the function should be attempted and fail; its events were {trail!r}"
    )
    failed = next(reason for status, reason in trail if status == "CREATE_FAILED") or ""
    assert _ALREADY_EXISTS.search(failed), (
        f"the function's CREATE_FAILED event does not carry the AlreadyExists handler code: {failed!r}"
    )
    assert _validation_findings(cfn, unchecked) == [], (
        f"validation ran although disabled: {_validation_findings(cfn, unchecked)!r}"
    )

    after = lam.get_function_configuration(FunctionName=taken)
    assert (after["CodeSha256"], after["Handler"]) == (made["CodeSha256"], "owner.handler"), (
        f"neither stack may replace the existing function; it now has handler {after['Handler']!r}"
    )
    assert _owner(lam, taken) == {"owner": "direct"}, "the existing function no longer answers as itself"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
