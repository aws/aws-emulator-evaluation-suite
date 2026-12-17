"""resume-durable-execution-of-unpaused-execution-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resume-durable-execution-of-unpaused-execution-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

# Parks on one callback; once the callback completes, the execution returns what it was sent.
_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _noop_submitter(callback_id, *_):
    return None


@durable_execution
def handler(event, context: DurableContext):
    got = context.wait_for_callback(
        _noop_submitter,
        name="parked",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    if isinstance(got, bytes):
        got = got.decode("utf-8")
    return {"delivered": got}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _gone_ok(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already gone."""
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise
    return call


def _reap_log_group(logs, name: str, *, reads: int = 4, interval_s: float = 5.0,
                    budget_s: float = 50.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent.

    A durable execution's last invocation can deliver its log lines well after it returns.
    """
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
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _execution_role(ctx, fn_name: str) -> str:
    """A role allowing the function's own logs and its durable checkpoints, nothing else."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-unpaused-role-")
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scope = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    logs_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [scope, f"{scope}:*"]},
        {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": logs_arn},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"{logs_arn}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="own-checkpoints", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="own-checkpoints"), "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, logs) -> str:
    fn_name = ctx.unique_name("sim2real-unpaused-fn-")
    role_arn = _execution_role(ctx, fn_name)
    ctx.on_cleanup(lambda n=fn_name: _reap_log_group(logs, f"/aws/lambda/{n}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A freshly created role is not assumable at once; Lambda says so with this code.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 10))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn_name),
                            "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return fn_name


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kw = {"DurableExecutionArn": arn, "MaxItems": 100, "IncludeExecutionData": True}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _poll(what: str, read, done, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


_ENDED = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended; its function is deleted after this."""
    if _status(lam, arn) in ("RUNNING", "PAUSING", "PAUSED"):
        lam.stop_durable_execution(DurableExecutionArn=arn)
        _poll("STOPPED", lambda: _status(lam, arn), lambda s: s == "STOPPED", 60)


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _kinds(lam, arn: str) -> list:
    return [e.get("EventType") for e in _history(lam, arn)]


def _steady_kinds(lam, arn: str, budget_s: float = 60.0) -> list:
    """History event types once two consecutive reads agree, so a parked execution is at rest."""
    last = None
    deadline = time.monotonic() + budget_s
    while True:
        now = _kinds(lam, arn)
        if now == last:
            return now
        if time.monotonic() > deadline:
            raise AssertionError(f"history still changing after {budget_s}s; last read {now!r}")
        last = now
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ResumeDurableExecution on a running execution that was never paused is refused and records
    nothing; once the same execution is paused, the identical resume succeeds.
    """
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    fn_name = _durable_function(ctx, lam, logs)
    name = ctx.unique_name("sim2real-unpaused-ex-")
    started = lam.invoke(FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b"{}", DurableExecutionName=name)
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _stop_if_open(lam, arn))

    def callback_ids():
        try:
            evs = _history(lam, arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        return [e["CallbackStartedDetails"]["CallbackId"] for e in evs
                if e.get("CallbackStartedDetails")]

    cb_ids = _poll("the callback checkpoint", callback_ids, bool, 240)
    assert _status(lam, arn) == "RUNNING", f"the parked execution reads {_status(lam, arn)!r}"
    before = _steady_kinds(lam, arn)

    got = _refusal(lambda: lam.resume_durable_execution(
        DurableExecutionArn=arn, Reason="nothing to resume"))
    assert got == ("ResourceConflictException",
                   "Durable Execution is not paused and cannot be resumed."), (
        f"resume of a running execution answered {got!r}")
    assert _status(lam, arn) == "RUNNING", f"after the refusal the execution reads {_status(lam, arn)!r}"
    kinds = _kinds(lam, arn)
    assert kinds == before, f"the refused resume changed history from {before!r} to {kinds!r}"

    lam.pause_durable_execution(DurableExecutionArn=arn)
    _poll("PAUSED", lambda: _status(lam, arn), lambda s: s == "PAUSED", 120)
    resp = lam.resume_durable_execution(DurableExecutionArn=arn, Reason="nothing to resume")
    assert resp["ResponseMetadata"]["HTTPStatusCode"] == 202, (
        f"resume of the paused execution answered {resp['ResponseMetadata']['HTTPStatusCode']!r}")
    _poll("RUNNING after resume", lambda: _status(lam, arn), lambda s: s == "RUNNING", 120)
    kinds = _kinds(lam, arn)
    assert kinds.count("ExecutionResumed") == 1, f"history after the accepted resume: {kinds!r}"
    lam.send_durable_execution_callback_success(CallbackId=cb_ids[0], Result=b"done")
    _poll("an ended execution", lambda: _status(lam, arn), lambda s: s in _ENDED, 240)
    assert _status(lam, arn) == "SUCCEEDED", f"the resumed execution ended {_status(lam, arn)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
