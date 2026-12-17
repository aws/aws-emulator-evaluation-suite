"""pause-succeeded-durable-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pause-succeeded-durable-execution-rejected"
GROUP = "durable-execution-pause"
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
    role_name = ctx.unique_name("sim2real-dxs-role-")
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
    fn_name = ctx.unique_name("sim2real-dxs-fn-")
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
    """PauseDurableExecution refuses an execution that already SUCCEEDED and leaves its result and
    status untouched, while the same pause on a waiting execution of the function is accepted.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PauseDurableExecution.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_durable_function(ctx)
    tag = ctx.unique_name("t-")
    finished = _start(ctx, lam, fn_name, ctx.unique_name("dxs-"),
                      {"value": 7, "tag": tag, "holdSeconds": 1})
    done = _await_status(lam, finished, _TERMINAL, 180)
    assert done["Status"] == "SUCCEEDED", f"the short execution ended {done['Status']!r}"

    got = _refusal(lambda: lam.pause_durable_execution(DurableExecutionArn=finished, Reason="late"))
    assert got == ("ResourceConflictException", "Durable Execution is in a terminal state and cannot be paused."), f"pausing a SUCCEEDED execution gave {got!r}"

    after = lam.get_durable_execution(DurableExecutionArn=finished)
    assert after["Status"] == "SUCCEEDED", f"a refused pause changed the status to {after['Status']!r}"
    assert "PauseDetails" not in after, f"a refused pause left PauseDetails {after['PauseDetails']!r}"
    assert json.loads(after["Result"]) == {"tripled": 21, "tag": tag}, (
        f"a refused pause changed the result to {after.get('Result')!r}"
    )
    paused_events = [e["EventType"] for e in _events(lam, finished) if e["EventType"] == "ExecutionPaused"]
    assert paused_events == [], f"a refused pause was recorded in history: {paused_events!r}"

    waiting = _start(ctx, lam, fn_name, ctx.unique_name("dxs-"),
                     {"value": 7, "tag": tag, "holdSeconds": 600})
    _await_event(lam, waiting, "WaitStarted", 120)
    lam.pause_durable_execution(DurableExecutionArn=waiting, Reason="late")
    held = _await_status(lam, waiting, {"PAUSED"} | _TERMINAL, 120)
    assert held["Status"] == "PAUSED", f"pausing a waiting execution ended as {held['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
