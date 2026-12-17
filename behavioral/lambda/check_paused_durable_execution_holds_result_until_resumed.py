"""paused-durable-execution-holds-result-until-resumed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "paused-durable-execution-holds-result-until-resumed"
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
    role_name = ctx.unique_name("sim2real-dxp-role-")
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
    fn_name = ctx.unique_name("sim2real-dxp-fn-")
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


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A paused durable execution's wait still elapses, but it does not run on or complete until
    it is resumed; then it finishes from its checkpoint with the result its code computes.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn_name = _make_durable_function(ctx)
    value = 14
    tag = ctx.unique_name("t-")
    reason = "downstream ledger under maintenance"
    control_tag = ctx.unique_name("c-")
    arn = _start(ctx, lam, fn_name, ctx.unique_name("dxp-"),
                 {"value": value, "tag": tag, "holdSeconds": 20})
    # An identical execution started at the same moment and never paused is the control.
    control = _start(ctx, lam, fn_name, ctx.unique_name("dxc-"),
                     {"value": value + 1, "tag": control_tag, "holdSeconds": 20})

    # Pause once the code is parked in its wait, so the pause takes effect without an invocation.
    _await_event(lam, arn, "WaitStarted", 120)
    lam.pause_durable_execution(DurableExecutionArn=arn, Reason=reason)
    paused = _await_status(lam, arn, {"PAUSED"} | _TERMINAL, 120)
    assert paused["Status"] == "PAUSED", f"a pause during a wait ended as {paused['Status']!r}"
    details = paused.get("PauseDetails")
    assert details is not None, f"a PAUSED execution reports no PauseDetails: {sorted(paused)!r}"
    assert details.get("Reason") == reason, f"PauseDetails.Reason is {details.get('Reason')!r}"
    assert details.get("ExecutionTimeoutPaused") is True, (
        f"ExecutionTimeoutPaused defaulted to {details.get('ExecutionTimeoutPaused')!r}, expected True"
    )

    # The control runs on past the same wait to its result; its latency from the wait's end to
    # completion calibrates how long the paused twin must keep holding.
    ran = _await_status(lam, control, _TERMINAL, 180)
    assert ran["Status"] == "SUCCEEDED", f"the unpaused control ended {ran['Status']!r}"
    assert json.loads(ran["Result"]) == {"tripled": (value + 1) * 3, "tag": control_tag}, (
        f"the unpaused control returned {ran.get('Result')!r}"
    )
    control_wait = [e for e in _events(lam, control) if e["EventType"] == "WaitSucceeded"]
    assert len(control_wait) == 1, f"the control recorded {len(control_wait)} WaitSucceeded events"
    latency_s = (ran["EndTimestamp"] - control_wait[0]["EventTimestamp"]).total_seconds()

    # The wait completes while paused; the execution must still hold, with no result, for at
    # least three times the control's latency past its own wait, with history frozen throughout.
    history = _await_event(lam, arn, "WaitSucceeded", 120)
    finished = [e["EventType"] for e in history if e["EventType"].startswith("Execution")
                and e["EventType"] not in ("ExecutionStarted", "ExecutionPaused")]
    assert finished == [], f"a paused execution recorded {finished!r} after its wait elapsed"
    frozen = {e["EventId"] for e in history}
    hold_until = time.monotonic() + max(3 * latency_s, 10.0)
    while True:
        held = lam.get_durable_execution(DurableExecutionArn=arn)
        assert held["Status"] == "PAUSED", f"a paused execution moved to {held['Status']!r} on its own"
        assert "Result" not in held, f"a paused execution exposes a result: {held.get('Result')!r}"
        grown = [e["EventType"] for e in _events(lam, arn) if e["EventId"] not in frozen]
        assert grown == [], f"a paused execution recorded {grown!r} after its wait elapsed"
        if time.monotonic() >= hold_until:
            break
        time.sleep(2)

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason="ledger back")
    done = _await_status(lam, arn, _TERMINAL, 180)
    assert done["Status"] == "SUCCEEDED", f"the resumed execution ended {done['Status']!r}"
    assert "PauseDetails" not in done, f"a finished execution still reports {done['PauseDetails']!r}"
    result = json.loads(done["Result"])
    assert result == {"tripled": value * 3, "tag": tag}, f"the resumed execution returned {result!r}"

    final = sorted(
        (e for e in _events(lam, arn) if e["EventType"] in ("ExecutionPaused", "ExecutionResumed")),
        key=lambda e: e["EventId"],
    )
    kinds = [e["EventType"] for e in final]
    assert kinds == ["ExecutionPaused", "ExecutionResumed"], f"pause/resume history is {kinds!r}"
    recorded = final[0].get("ExecutionPausedDetails", {}).get("Reason", {}).get("Payload")
    assert recorded == reason, f"ExecutionPaused recorded reason {recorded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
