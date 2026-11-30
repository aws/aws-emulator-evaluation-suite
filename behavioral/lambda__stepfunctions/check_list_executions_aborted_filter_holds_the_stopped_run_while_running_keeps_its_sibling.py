"""list-executions-aborted-filter-holds-the-stopped-run-while-running-keeps-its-sibling."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-executions-aborted-filter-holds-the-stopped-run-while-running-keeps-its-sibling"
GROUP = "execution-inventory"
SERVICES = ['lambda', 'stepfunctions']

_OK_SRC = (
    "def handler(event, context):\n"
    "    return {'ok': True, 'echo': event}\n"
)
_STOP_ERROR = "Operator.Cancelled"
_STOP_CAUSE = "stopped before the processing task ran"


def _held_asl(target_arn: str) -> str:
    """A long Wait in front of the LambdaInvoke task, so an execution stays RUNNING until stopped."""
    return json.dumps({"StartAt": "Hold", "States": {
        "Hold": {"Type": "Wait", "Seconds": 900, "Next": "InvokeProcessingLambda"},
        "InvokeProcessingLambda": {
            "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
            "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _stop_if_running(sfn, arn: str) -> None:
    """Cleanup: stop the execution unless it already ended; raise on any other failure."""
    try:
        if sfn.describe_execution(executionArn=arn)["status"] == "RUNNING":
            sfn.stop_execution(executionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ExecutionDoesNotExist":
            raise


@tags('axis:happy-path', 'cap:c4', 'concern:representation', 'dp:api', 'plane:data')
def run(ctx) -> None:
    """StopExecution moves one of two held executions to ABORTED: statusFilter ABORTED lists only it, RUNNING only its sibling.

    The stopped run keeps the given error and cause and its history ends aborted before the Lambda task was ever scheduled.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")

    _, ok_arn = _create_function(ctx, lam, _OK_SRC, _lambda_role(ctx, iam))
    sm_role = _make_role(ctx, iam, "states.amazonaws.com", [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": ok_arn}])
    _, sm = _create_state_machine(ctx, sfn, _held_asl(ok_arn), sm_role)

    held = []
    for _ in range(2):
        arn = sfn.start_execution(stateMachineArn=sm, name="sim2real-x-" + uuid.uuid4().hex[:12],
                                  input='{"executionType": "scheduled"}')["executionArn"]
        ctx.on_cleanup(lambda a=arn: _stop_if_running(sfn, a))
        held.append(arn)
    stopped, sibling = held

    sfn.stop_execution(executionArn=stopped, error=_STOP_ERROR, cause=_STOP_CAUSE)
    desc = _poll_until(lambda: sfn.describe_execution(executionArn=stopped),
                       lambda d: d["status"] != "RUNNING", timeout_s=60.0, interval_s=2.0,
                       description="the stopped execution leaves RUNNING")
    assert (desc["status"], desc.get("error"), desc.get("cause")) == ("ABORTED", _STOP_ERROR, _STOP_CAUSE), (
        f"the stopped execution must be ABORTED with the given error and cause; got "
        f"{(desc['status'], desc.get('error'), desc.get('cause'))!r}"
    )

    def by_status() -> dict:
        return {s: [e["executionArn"] for e in _list_executions(sfn, sm, statusFilter=s)]
                for s in ("ABORTED", "RUNNING", "SUCCEEDED", "FAILED")}

    want = {"ABORTED": [stopped], "RUNNING": [sibling], "SUCCEEDED": [], "FAILED": []}
    got = _poll_until(by_status, lambda g: g == want, timeout_s=60.0, interval_s=3.0,
                      description="each status filter lists exactly its executions")
    assert got == want, f"status filters returned {got!r}"

    types = [e["type"] for e in sfn.get_paginator("get_execution_history").paginate(
        executionArn=stopped).build_full_result()["events"]]
    assert types[-1] == "ExecutionAborted" and "TaskScheduled" not in types, (
        f"the stopped run must end ExecutionAborted without ever scheduling the Lambda task; "
        f"history {types!r}"
    )


_TAGS = {"sim2real:managed": "true", "sim2real": CHECK[:200]}
_TAGLIST = [{"Key": k, "Value": v} for k, v in _TAGS.items()]
_SFN_TAGLIST = [{"key": k, "value": v} for k, v in _TAGS.items()]
_FN_CREATE_TIMEOUT_S = 240


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll_until(probe, predicate, *, timeout_s=180.0, interval_s=1.0, description="condition"):
    """Bounded poll on an observable condition; raises on timeout."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _zip_handler(src: str) -> bytes:
    """A one-file deployment package built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("handler.py", src)
    return buf.getvalue()


def _make_role(ctx, iam, service, statements):
    """One tagged role trusted by one AWS service with one inline policy; cleanups registered LIFO."""
    name = ctx.unique_name("sim2real-scn-role-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_TAGLIST,
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _lambda_role(ctx, iam):
    """The functions' execution role: CloudWatch Logs only."""
    return _make_role(ctx, iam, "lambda.amazonaws.com", [
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": "*"}])


def _create_function(ctx, lam, src, role_arn, **extra):
    """Create an inline-source function, retrying while a fresh role is not yet assumable."""
    name = ctx.unique_name("sim2real-scn-fn-")
    deadline = time.monotonic() + _FN_CREATE_TIMEOUT_S
    last = None
    while time.monotonic() < deadline:
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn,
                Handler="handler.handler", Code={"ZipFile": _zip_handler(src)},
                Timeout=20, Tags=_TAGS, **extra,
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last = exc.response["Error"]
            time.sleep(5.0)
            continue
        # LIFO: the log group's reap is registered first so it runs after the function's delete.
        ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
        ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                                 "ResourceNotFoundException"))
        lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
        return name, arn
    raise AssertionError(
        f"no Lambda became creatable within {_FN_CREATE_TIMEOUT_S}s; last error {last!r}"
    )


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if it keeps returning."""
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


def _asl(target_arn: str, state: str = "InvokeProcessingLambda") -> str:
    """A one-state definition: a single LambdaInvoke task with no Retry block."""
    return json.dumps({"StartAt": state, "States": {state: {
        "Type": "Task", "Resource": "arn:aws:states:::lambda:invoke",
        "Parameters": {"FunctionName": target_arn, "Payload.$": "$"}, "End": True}}})


def _create_state_machine(ctx, sfn, definition, role_arn):
    """A tagged STANDARD state machine; its delete is registered at once."""
    name = ctx.unique_name("sim2real-scn-sm-")
    arn = sfn.create_state_machine(name=name, definition=definition, roleArn=role_arn,
                                   type="STANDARD", tags=_SFN_TAGLIST)["stateMachineArn"]
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn),
                             "StateMachineDoesNotExist"))
    return name, arn


def _list_executions(sfn, sm_arn, **kw):
    """Every execution of ``sm_arn`` matching ``kw``, across all pages."""
    out = []
    for page in sfn.get_paginator("list_executions").paginate(stateMachineArn=sm_arn, **kw):
        out.extend(page.get("executions") or [])
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
