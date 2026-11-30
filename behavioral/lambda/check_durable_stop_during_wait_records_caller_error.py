"""durable-stop-during-wait-records-caller-error."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-stop-during-wait-records-caller-error"
GROUP = "state-machine"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def stage_order(step_context, order):
    return {"staged": order}


@durable_step
def ship_order(step_context, order):
    return {"shipped": order}


@durable_execution
def lambda_handler(event, context: DurableContext):
    staged = context.step(stage_order(event["order"]))
    context.wait(Duration.from_seconds(int(event["hold_s"])), name="cooling-off")
    shipped = context.step(ship_order(event["order"]))
    return {"staged": staged, "shipped": shipped}
'''

_ROLE_NOT_READY = "The role defined for the function cannot be assumed by Lambda."
_HOLD_S = 600


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget_s(ctx, cap_s: float) -> float:
    return max(5.0, min(cap_s, _time_left(ctx) - 60.0))


def _poll(ctx, read, done, cap_s: float, what: str):
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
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


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only to checkpoint this function and write its logs."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dwait-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    log_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                       "logs:PutLogEvents"], "Resource": log_arn},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))
    return arn


def _make_function(ctx, fn_name: str, role_arn: str) -> None:
    lam = ctx.client("lambda")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": buf.getvalue()},
                Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Message"] != _ROLE_NOT_READY or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _frozen_history(ctx, lam, arn: str, reads: int = 5) -> list:
    """History once ``reads`` consecutive reads, 2 s apart, list the same events."""
    deadline = time.monotonic() + _budget_s(ctx, 120)
    seen, same = None, 0
    while True:
        events = _history(lam, arn)
        shape = [(e["EventType"], e.get("Id"), e.get("Name")) for e in events]
        same = same + 1 if shape == seen else 1
        seen = shape
        if same >= reads:
            return events
        if time.monotonic() > deadline:
            raise AssertionError(f"history of the stopped execution kept changing; last {shape!r}")
        time.sleep(2)


def _waits_started(lam, arn: str) -> list:
    try:
        events = _history(lam, arn)
    except ClientError as exc:
        # The execution becomes readable a moment after the invoke is accepted.
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [e for e in events if e["EventType"] == "WaitStarted"]


def _status(lam, arn: str) -> str:
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "NOT_VISIBLE_YET"
        raise


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Stopping a durable execution while it sits in a wait ends it as STOPPED with the caller's
    error in history; the wait is neither completed nor cancelled, and later steps never start.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-functions.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-dwait-")
    role_arn = _make_role(ctx, fn_name)
    _make_function(ctx, fn_name, role_arn)

    order = ctx.unique_name("ord-")
    resp = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("hold-"),
        Payload=json.dumps({"order": order, "hold_s": _HOLD_S}).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]

    started = _poll(
        ctx, lambda: _waits_started(lam, arn),
        lambda found: bool(found), 120, "the wait starting",
    )
    assert len(started) == 1, f"expected one WaitStarted event, got {started!r}"
    wait_id = started[0]["Id"]
    assert started[0]["WaitStartedDetails"]["Duration"] == _HOLD_S, (
        f"WaitStarted recorded duration {started[0]['WaitStartedDetails']!r}, expected {_HOLD_S}"
    )

    reason = {"ErrorType": "OrderWithdrawn", "ErrorMessage": f"order {order} withdrawn"}
    lam.stop_durable_execution(DurableExecutionArn=arn, Error=reason)
    final = _poll(ctx, lambda: _status(lam, arn), lambda s: s == "STOPPED", 120,
                  "the execution reaching STOPPED")
    assert final == "STOPPED", f"execution ended {final!r} after the stop, expected STOPPED"

    # A stopped execution's history must stop growing before the wait's missing outcome and the
    # unstarted later step can be asserted.
    events = _frozen_history(ctx, lam, arn)
    kinds = [e["EventType"] for e in events]
    wait_ends = [e for e in events if e.get("Id") == wait_id and e["EventType"] != "WaitStarted"]
    assert wait_ends == [], (
        f"a stop is not a wait outcome, yet the wait recorded {wait_ends!r}; history {kinds!r}"
    )

    stopped = [e for e in events if e["EventType"] == "ExecutionStopped"]
    assert len(stopped) == 1, f"expected one ExecutionStopped event, got {kinds!r}"
    payload = stopped[0]["ExecutionStoppedDetails"]["Error"]["Payload"]
    got = (payload.get("ErrorType"), payload.get("ErrorMessage"))
    assert got == (reason["ErrorType"], reason["ErrorMessage"]), (
        f"ExecutionStopped carried {got!r}, expected the caller's {reason!r}"
    )

    step_names = [e.get("Name") for e in events if e["EventType"] == "StepStarted"]
    assert step_names == ["stage_order"], (
        f"only the step before the wait may start; StepStarted names were {step_names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
