"""durable-execution-paused-during-wait-runs-next-step-only-after-resume."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-paused-during-wait-runs-next-step-only-after-resume"
GROUP = "durable-pause-resume"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def opening(step_context, tag):
    return "opened-" + tag


@durable_step
def closing(step_context, tag):
    return "closed-" + tag


@durable_execution
def handler(event, context: DurableContext):
    first = context.step(opening(event["tag"]))
    context.wait(Duration.from_seconds(int(event["hold"])))
    last = context.step(closing(event["tag"]))
    return {"first": first, "last": last}
'''

_HOLD_S = 15
_REASON = "holding while a dependency is checked"
_TRANSIENT = ("RUNNING", "PAUSING")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_function(lam, fn: str, budget_s: float = 420.0) -> None:
    """Delete the function and wait until it reads not found: the delete finishes in the
    background, and its role must not be removed before then."""
    try:
        lam.delete_function(FunctionName=fn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline, pause = time.monotonic() + budget_s, 5.0
    while True:
        try:
            lam.get_function(FunctionName=fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the function still read back {budget_s}s after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete ``name`` until several reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept returning for {budget_s}s")
            time.sleep(interval_s)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", _WORKFLOW)
    return buf.getvalue()


def _execution_role(ctx, fn: str) -> str:
    """A role Lambda assumes, allowed only its own logs and checkpoints of this one function."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-dpause-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": f"arn:{part}:lambda:{ctx.region}:{ctx.account}:function:{fn}*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="durable-checkpoints",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable-checkpoints"),
        "NoSuchEntity"))
    # fixed-wait: IAM exposes no read that reports an inline policy as effective
    time.sleep(8)
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(pause)
            pause = min(pause * 1.5, 10.0)


def _halt(lam, arn: str, reads: int = 25) -> None:
    """Stop the execution if it is open, delete it once it has ended and wait until it reads not
    found, so the function delete leaves nothing behind; a fresh ARN may miss before it is seen."""
    stop_sent = delete_sent = False
    misses, delay = 0, 2.0
    for _ in range(reads):
        try:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            misses += 1
            if delete_sent or misses >= 3:
                return
        else:
            misses = 0
            if status in ("RUNNING", "PAUSING", "PAUSED"):
                if not stop_sent:
                    stop_sent = True
                    try:
                        lam.stop_durable_execution(DurableExecutionArn=arn)
                    except ClientError as exc:
                        if exc.response["Error"]["Code"] != "ResourceConflictException":
                            raise
            elif status != "DELETING" and not delete_sent:
                try:
                    lam.delete_durable_execution(DurableExecutionArn=arn)
                    delete_sent = True
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code == "ResourceNotFoundException":
                        return
                    if code != "ResourceConflictException":
                        raise
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError(f"the execution was not stopped and deleted within {reads} reads")


def _settled(lam, arn: str, transient, budget_s: float = 150.0) -> dict:
    """GetDurableExecution once its status leaves ``transient``; a fresh ARN may read 404 first."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if last["Status"] not in transient:
                return last
        time.sleep(2)
    raise AssertionError(f"execution status stayed in {transient!r} for {budget_s}s: {last!r}")


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return events


def _until_waiting(lam, arn: str, budget_s: float = 90.0) -> None:
    """Poll the history until the wait has started, so the function is no longer running."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            kinds = [e["EventType"] for e in _history(lam, arn)]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if "WaitStarted" in kinds:
                return
        time.sleep(1)
    raise AssertionError(f"the execution never reached its wait within {budget_s}s")


def _closing_steps(events: list) -> list:
    return [e["EventType"] for e in events
            if e["EventType"].startswith("Step") and e.get("Name") == "closing"]


def _start(ctx, lam, fn: str, tag: str) -> str:
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("dpause-"),
                         Payload=json.dumps({"tag": tag, "hold": _HOLD_S}).encode())
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _halt(lam, a))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A durable execution paused during its wait does not run its next step while paused, even
    after the wait elapses, then resumes from its checkpoint and finishes with the same result.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dpause-fn-")
    # Registered first so it runs last, once the role that lets Lambda write logs is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _execution_role(ctx, fn)

    _create_function(lam, FunctionName=fn, Runtime="python3.13", Handler="workflow.handler",
                     Role=role, Code={"ZipFile": _package()}, Timeout=30,
                     DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                     Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    held = _start(ctx, lam, fn, "held")
    _until_waiting(lam, held)
    lam.pause_durable_execution(DurableExecutionArn=held, Reason=_REASON)
    paused = _settled(lam, held, ("RUNNING", "PAUSING"))
    assert paused["Status"] == "PAUSED", f"after the pause the status is {paused['Status']!r}"
    details = paused.get("PauseDetails", {})
    assert details.get("Reason") == _REASON and details.get("ExecutionTimeoutPaused") is True, (
        f"PauseDetails of the paused execution: {details!r}")

    # The twin runs the same workflow unpaused; its duration bounds how long the pause is held.
    began = time.monotonic()
    twin = _start(ctx, lam, fn, "twin")
    twin_done = _settled(lam, twin, _TRANSIENT, budget_s=180.0)
    latency = time.monotonic() - began
    assert twin_done["Status"] == "SUCCEEDED", (
        f"the unpaused twin ended {twin_done['Status']!r}: {twin_done.get('Error')!r}")
    assert json.loads(twin_done["Result"]) == {"first": "opened-twin", "last": "closed-twin"}, (
        f"the unpaused twin returned {twin_done['Result']!r}")

    window = max(10.0, 3 * latency, 2.0 * _HOLD_S)
    deadline = time.monotonic() + window
    seen_status, leaked = set(), []
    while True:
        seen_status.add(lam.get_durable_execution(DurableExecutionArn=held)["Status"])
        leaked = _closing_steps(_history(lam, held))
        if leaked or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert seen_status == {"PAUSED"}, f"while paused the status read as {sorted(seen_status)!r}"
    assert leaked == [], f"the step after the wait ran while paused: {leaked!r}"

    lam.resume_durable_execution(DurableExecutionArn=held, Reason="dependency is healthy")
    done = _settled(lam, held, ("RUNNING", "PAUSING", "PAUSED"), budget_s=180.0)
    assert done["Status"] == "SUCCEEDED", (
        f"the resumed execution ended {done['Status']!r}: {done.get('Error')!r}")
    assert json.loads(done["Result"]) == {"first": "opened-held", "last": "closed-held"}, (
        f"the resumed execution returned {done['Result']!r}")

    events = _history(lam, held)
    kinds = [e["EventType"] for e in events]
    assert kinds.count("ExecutionPaused") == 1 and kinds.count("ExecutionResumed") == 1, (
        f"pause and resume events in the history: {kinds!r}")
    assert kinds.index("ExecutionPaused") < kinds.index("ExecutionResumed"), (
        f"the resume was recorded before the pause: {kinds!r}")
    closing_start = kinds.index("StepStarted", kinds.index("WaitStarted"))
    assert kinds.index("ExecutionResumed") < closing_start, (
        f"the closing step started before the resume: {kinds!r}")
    opening_runs = [e["EventType"] for e in events
                    if e["EventType"] == "StepSucceeded" and e.get("Name") == "opening"]
    assert opening_runs == ["StepSucceeded"], (
        f"the step before the pause ran again on resume: {opening_runs!r}")
    assert _closing_steps(events) == ["StepStarted", "StepSucceeded"], (
        f"the closing step's events: {_closing_steps(events)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
