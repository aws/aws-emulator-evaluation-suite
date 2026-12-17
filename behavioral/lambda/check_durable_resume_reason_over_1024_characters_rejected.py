"""durable-resume-reason-over-1024-characters-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-resume-reason-over-1024-characters-rejected"
GROUP = "durable-executions"
SERVICES = ["lambda"]

REASON_MAX = 1024
HOLD_S = 40

# A durable wait parks the execution between invocations, so a pause lands on PAUSED directly.
_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(int(event["park_s"])), name="park")
    return {"parked_for": int(event["park_s"])}
'''

_DONE = ("SUCCEEDED", "FAILED", "STOPPED", "TIMED_OUT")
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 8, interval_s: float = 2.0,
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


def _until(ctx, probe, label: str, ceiling_s: float = 240.0):
    """Re-read ``probe`` until it gives something truthy, inside the check's remaining time."""
    remaining = ctx.time_left()
    span = ceiling_s if remaining is None else max(5.0, min(ceiling_s, remaining - 60.0))
    stop = time.monotonic() + span
    seen = None
    while time.monotonic() < stop:
        seen = probe()
        if seen:
            return seen
        time.sleep(2)
    raise AssertionError(f"gave up waiting for {label}; last read {seen!r}")


def _refused(call) -> tuple:
    """``(code, message)`` the call is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


def _make_function(ctx, lam, name: str) -> None:
    """A durable function whose role may only checkpoint its own executions and log."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-rsn-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    own = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{name}"
    grants = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [own, f"{own}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{name}:*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run", PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    backoff = 1.0
    for attempt in range(1, 11):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=arn, Handler="app.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role becomes assumable by Lambda only once IAM has propagated it.
            if exc.response["Error"]["Message"] != _ROLE_PENDING or attempt == 10:
                raise
            time.sleep(backoff)
            backoff = min(backoff * 2, 10.0)
    ctx.on_cleanup(lambda: _remove_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _remove_function(lam, name: str, reads: int = 150) -> None:
    """Delete the function, then read until it is gone."""
    try:
        lam.delete_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    for _ in range(reads):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(1)
    raise AssertionError(f"the function still read back after {reads} reads following its delete")


def _status(lam, arn: str):
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=False)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _end_execution(lam, arn: str) -> None:
    """Stop the execution unless it already ended, then wait for a terminal status."""
    now = _status(lam, arn)
    if now is not None and now not in _DONE:
        try:
            lam.stop_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    for _ in range(40):
        now = _status(lam, arn)
        if now is None or now in _DONE:
            return
        time.sleep(2)
    raise AssertionError(f"the execution stayed {now!r} through cleanup")


def _history(lam, arn: str) -> list:
    """All history events of the execution, data included, across pages."""
    events, marker = [], None
    for _ in range(20):
        kw = {"DurableExecutionArn": arn, "MaxItems": 200, "IncludeExecutionData": True}
        if marker:
            kw["Marker"] = marker
        page = lam.get_durable_execution_history(**kw)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events
    raise AssertionError("the execution history ran past 20 pages")


def _of_type(lam, arn: str, kind: str) -> list:
    return [e for e in _history(lam, arn) if e["EventType"] == kind]


def _waiting(lam, arn: str) -> bool:
    """Whether the execution has started its wait; it is unreadable until Lambda registers it."""
    try:
        return bool(_of_type(lam, arn, "WaitStarted"))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A paused execution refuses a resume whose Reason is 1025 characters and stays PAUSED; a
    1024-character Reason resumes it, is stored whole in the ExecutionResumed event, and the run ends.
    """
    lam = ctx.client("lambda")
    fn = ctx.unique_name("sim2real-rsn-")
    _make_function(ctx, lam, fn)

    began = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=ctx.unique_name("rsn-"),
        Payload=json.dumps({"park_s": HOLD_S}).encode(),
    )
    assert began["StatusCode"] == 202, f"the durable invoke answered {began['StatusCode']!r}"
    arn = began["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _end_execution(lam, arn))
    _until(ctx, lambda: _waiting(lam, arn), "the execution to start its wait")

    lam.pause_durable_execution(DurableExecutionArn=arn)
    _until(ctx, lambda: _status(lam, arn) == "PAUSED", "the execution to reach PAUSED")

    # The reason text derives from this run's function name, so it differs on every run.
    seed = (fn + "|") * (REASON_MAX // len(fn) + 2)
    at_max, past_max = seed[:REASON_MAX], seed[:REASON_MAX + 1]

    got = _refused(lambda: lam.resume_durable_execution(DurableExecutionArn=arn, Reason=past_max))
    want = ("ValidationException",
            "1 validation error detected: Value at 'reason' failed to satisfy constraint: "
            f"Member must have length less than or equal to {REASON_MAX}")
    assert got == want, f"a {len(past_max)}-character Reason was refused with {got!r}, expected {want!r}"
    assert _status(lam, arn) == "PAUSED", f"after the refusal the execution reads {_status(lam, arn)!r}"
    assert _of_type(lam, arn, "ExecutionResumed") == [], "the refused resume left a resume event"

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason=at_max)
    ended = _until(ctx, lambda: (lambda s: s if s in _DONE else None)(_status(lam, arn)),
                   "the resumed execution to end")
    final = lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)
    assert ended == "SUCCEEDED", f"the resumed execution ended {ended!r}: {final.get('Error')!r}"
    assert json.loads(final["Result"]) == {"parked_for": HOLD_S}, f"it returned {final['Result']!r}"

    resumed = _of_type(lam, arn, "ExecutionResumed")
    assert len(resumed) == 1, f"history holds {len(resumed)} ExecutionResumed events, expected 1"
    recorded = resumed[0]["ExecutionResumedDetails"]["Reason"]
    assert recorded.get("Truncated") is not True, f"history marks the Reason omitted: {recorded!r}"
    stored = recorded.get("Payload")
    assert stored == at_max, (
        f"the stored Reason has {len(stored or '')} characters and "
        f"{'matches' if stored == at_max else 'differs from'} the {REASON_MAX} sent"
    )

    # The durable function's delete settles in the background; its log group is reaped after.
    _remove_function(lam, fn)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
