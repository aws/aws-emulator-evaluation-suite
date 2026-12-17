"""delete-unfinished-durable-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-unfinished-durable-execution-rejected"
GROUP = "durable-execution-delete"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def triple(step_context, value):
    return value * 3


@durable_execution
def lambda_handler(event, context: DurableContext):
    tripled = context.step(triple(event["value"]))
    context.wait(Duration.from_seconds(event["holdSeconds"]), name="hold")
    return {"tripled": tripled, "tag": event["tag"]}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}
_NOT_TERMINAL = "Durable Execution is not in a terminal state and cannot be deleted."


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx, fn_name: str) -> str:
    """An execution role whose inline policy grants checkpointing and the function's own logs."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-dxd-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
                "Resource": [fn_arn, f"{fn_arn}:*"],
            },
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [group_arn, f"{group_arn}:*"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="durable-run", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="durable-run"), "NoSuchEntity"
    ))
    return role_arn


def _make_durable_function(ctx) -> str:
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-dxd-fn-")
    role_arn = _make_role(ctx, fn_name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    code = _package()
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="lambda_function.lambda_handler",
                Code={"ZipFile": code},
                Timeout=30,
                MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role takes a few seconds before Lambda can assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return fn_name


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended, so nothing runs after its function is gone."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _TERMINAL and status != "DELETING":
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _start(ctx, lam, fn_name: str, name: str, payload: dict) -> str:
    resp = lam.invoke(
        FunctionName=fn_name,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=name,
        Payload=json.dumps(payload).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp.get("DurableExecutionArn")
    deadline = time.monotonic() + 60
    while not arn:
        found = lam.list_durable_executions_by_function(
            FunctionName=fn_name, DurableExecutionName=name
        ).get("DurableExecutions", [])
        if found:
            arn = found[0]["DurableExecutionArn"]
            break
        assert time.monotonic() < deadline, f"execution {name!r} never listed for its function"
        time.sleep(2)
    ctx.on_cleanup(lambda a=arn: _stop_if_open(lam, a))
    return arn


def _events(lam, arn: str) -> list:
    out: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out
        kwargs["Marker"] = marker


def _await_event(lam, arn: str, event_type: str, budget_s: float) -> list:
    """The history once it holds ``event_type``; raises when it never appears."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            events = _events(lam, arn)
        except ClientError as exc:
            # A just-started execution can take a moment to become readable.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            events = []
        if any(e["EventType"] == event_type for e in events):
            return events
        if time.monotonic() > deadline:
            seen = [e["EventType"] for e in events]
            raise AssertionError(f"history never recorded {event_type} in {budget_s}s: {seen!r}")
        time.sleep(2)


def _await_status(lam, arn: str, wanted: set, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = lam.get_durable_execution(DurableExecutionArn=arn)
        if got["Status"] in wanted:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"execution stayed {got['Status']!r}, never reached {sorted(wanted)!r}")
        time.sleep(2)


def _await_listed(lam, fn_name: str, name: str, status: str, budget_s: float) -> None:
    """Poll the function's execution list until the named execution lists with ``status``."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = [e["Status"] for e in lam.list_durable_executions_by_function(
            FunctionName=fn_name, DurableExecutionName=name)["DurableExecutions"]]
        if listed == [status]:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the execution lists as {listed!r}, never [{status!r}]")
        time.sleep(2)


def _refusal(call) -> tuple:
    """The ``(code, message)`` a refused call raises; an unexpected success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteDurableExecution refuses an execution that has not reached a terminal status and leaves
    it running; once stopped, the identical delete is accepted and the execution is gone.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_DeleteDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_durable_function(ctx)
    exec_name = ctx.unique_name("dxd-")
    arn = _start(ctx, lam, fn_name, exec_name, {"value": 2, "tag": "hold", "holdSeconds": 600})
    _await_event(lam, arn, "WaitStarted", 120)

    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceConflictException", _NOT_TERMINAL), f"deleting a RUNNING execution gave {got!r}"

    still = lam.get_durable_execution(DurableExecutionArn=arn)
    assert still["Status"] == "RUNNING", f"a refused delete moved the execution to {still['Status']!r}"
    assert still["DurableExecutionName"] == exec_name, (
        f"the execution reads back as {still['DurableExecutionName']!r}, expected {exec_name!r}"
    )

    lam.stop_durable_execution(DurableExecutionArn=arn)
    stopped = _await_status(lam, arn, _TERMINAL, 120)
    assert stopped["Status"] == "STOPPED", f"a stopped execution ended {stopped['Status']!r}"
    _await_event(lam, arn, "ExecutionStopped", 60)
    _await_listed(lam, fn_name, exec_name, "STOPPED", 60)

    # Readiness is the STOPPED status on the execution, its history and its function's list; an
    # execution all three read as terminal is never refused as not terminal.
    for attempt in range(3):
        try:
            accepted = lam.delete_durable_execution(DurableExecutionArn=arn)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            assert err.get("Message") != _NOT_TERMINAL, (
                "deleting an execution that reads STOPPED was refused as not terminal"
            )
            if err["Code"] != "ResourceConflictException" or attempt == 2:
                raise
            time.sleep(2)
    assert accepted["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"deleting a STOPPED execution answered HTTP {accepted['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    assert "DeletionRequestTimestamp" in accepted, f"the delete returned {sorted(accepted)!r}"

    deadline = time.monotonic() + 180
    while True:
        try:
            left = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        assert time.monotonic() < deadline, f"the deleted execution still reads {left!r} after 180s"
        time.sleep(2)
    assert gone == ("ResourceNotFoundException", "Durable Execution does not exist"), f"reading a deleted execution gave {gone!r}"

    again = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert again == ("ResourceNotFoundException", "Durable Execution does not exist"), f"deleting it a second time gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
