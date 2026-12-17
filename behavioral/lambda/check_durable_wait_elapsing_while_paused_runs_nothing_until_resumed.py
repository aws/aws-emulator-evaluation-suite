"""durable-wait-elapsing-while-paused-runs-nothing-until-resumed."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-wait-elapsing-while-paused-runs-nothing-until-resumed"
GROUP = "state-machine"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def reserve(step_context, ticket):
    return "reserved:" + ticket


@durable_step
def confirm(step_context, ticket):
    return "confirmed:" + ticket


@durable_execution
def handler(event, context: DurableContext):
    held = context.step(reserve(event["ticket"]))
    context.wait(Duration.from_seconds(int(event["hold_s"])), name="hold")
    done = context.step(confirm(event["ticket"]))
    return {"held": held, "done": done}
'''

_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."
_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _remaining(ctx, cap_s: float) -> float:
    """``cap_s`` clipped to what the runner still allows, keeping a minute for cleanup."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(5.0, min(cap_s, left - 60.0))


def _until(ctx, read, ok, cap_s: float, what: str):
    """Read until ``ok(value)``; raise naming ``what`` and the last value when time runs out."""
    stop_at = time.monotonic() + _remaining(ctx, cap_s)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop_at:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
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



def _execution_role(ctx, fn_name: str) -> str:
    """A role Lambda assumes to checkpoint this one function and write its log group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durrole-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    group_arn = f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}:*"
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": [fn_arn, f"{fn_arn}:*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": group_arn},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="checkpoint-and-log",
                        PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoint-and-log"),
        "NoSuchEntity"))
    return arn


def _delete_function(lam, fn_name: str, budget_s: float = 150.0) -> None:
    """Delete the function and wait until it reads as not found, so its role outlives it."""
    lam.delete_function(FunctionName=fn_name)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            lam.get_function(FunctionName=fn_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"function still present {budget_s}s after its delete")
        time.sleep(2)


def _durable_function(ctx, lam, fn_name: str, role_arn: str) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("workflow.py", _WORKFLOW)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{fn_name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="workflow.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role becomes assumable by Lambda only after IAM propagates it.
            if exc.response["Error"]["Message"] != _ROLE_PENDING or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: _delete_function(lam, fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _stop_if_open(lam, arn: str) -> None:
    """Stop the execution unless it already ended."""
    try:
        status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status not in _TERMINAL and status != "DELETING":
        lam.stop_durable_execution(DurableExecutionArn=arn)


def _await_last_report(lam, logs, fn_name: str, arn: str, budget_s: float = 45.0) -> None:
    """Give the last invocation's log flush a bounded chance to land before the group is reaped.

    A flush that lands after the reap recreates the group; the reap still raises if it keeps
    coming back, so reaching the deadline here is not itself a failure.
    """
    ids = [e["InvocationCompletedDetails"]["RequestId"] for e in _events(lam, arn)
           if e["EventType"] == "InvocationCompleted"]
    if not ids:
        return
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            hits = logs.filter_log_events(
                logGroupName=f"/aws/lambda/{fn_name}",
                filterPattern=f'"REPORT RequestId: {ids[-1]}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            hits = []
        if hits:
            return
        time.sleep(2)


def _start(ctx, lam, fn_name: str, ticket: str, hold_s: int, name: str) -> str:
    resp = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=name,
        Payload=json.dumps({"ticket": ticket, "hold_s": hold_s}).encode(),
    )
    assert resp["StatusCode"] == 202, f"the durable invoke answered {resp['StatusCode']!r}"
    arn = resp["DurableExecutionArn"]
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda a=arn: _await_last_report(lam, logs, fn_name, a))
    ctx.on_cleanup(lambda a=arn: _stop_if_open(lam, a))
    return arn


def _events(lam, arn: str) -> list:
    """The execution's whole history, every page; empty while it is not yet readable."""
    out, marker = [], None
    while True:
        args = {"DurableExecutionArn": arn, "IncludeExecutionData": True, "MaxItems": 1000}
        if marker:
            args["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**args)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not out:
                return []
            raise
        out.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return out


def _parked_in_wait(lam, arn: str) -> bool:
    """True once the wait has started and the invocation that started it has ended."""
    events = _events(lam, arn)
    waits = [e["EventId"] for e in events if e["EventType"] == "WaitStarted"]
    ended = [e["EventId"] for e in events if e["EventType"] == "InvocationCompleted"]
    return bool(waits) and any(i > waits[0] for i in ended)


def _status(lam, arn: str) -> str:
    return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]


def _hold(lam, arn: str, seen: int, window_s: float = 30.0) -> tuple:
    """Statuses read over a fixed window, and every history event past the first ``seen``."""
    statuses, stop_at = [], time.monotonic() + window_s
    while True:
        statuses.append(_status(lam, arn))
        if time.monotonic() >= stop_at:
            return statuses, [e["EventType"] for e in _events(lam, arn)[seen:]]
        time.sleep(3)


# timing:real-time — workflow: 20 s
@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data",
      "timing:real-time")
def run(ctx) -> None:
    """A wait that elapses while its durable execution is paused is recorded, yet the function is
    not invoked; on resume the next step runs and the pause and resume reasons reach history.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-pause-resume.html
    """
    lam = ctx.client("lambda")
    fn_name = ctx.unique_name("sim2real-durpau-")
    _durable_function(ctx, lam, fn_name, _execution_role(ctx, fn_name))
    arn = _start(ctx, lam, fn_name, "T-400", 20, ctx.unique_name("hold-"))
    _until(ctx, lambda: _parked_in_wait(lam, arn), bool, 120, "the execution to park in its wait")

    pause_reason, resume_reason = "downstream degraded", "downstream healthy"
    lam.pause_durable_execution(DurableExecutionArn=arn, Reason=pause_reason)
    _until(ctx, lambda: _status(lam, arn), lambda s: s == "PAUSED", 120, "status PAUSED")
    details = lam.get_durable_execution(DurableExecutionArn=arn)["PauseDetails"]
    assert details.get("Reason") == pause_reason, f"PauseDetails reason {details.get('Reason')!r}"
    assert details["ExecutionTimeoutPaused"] is True, f"PauseDetails {details!r}"

    _until(ctx, lambda: [e for e in _events(lam, arn) if e["EventType"] == "WaitSucceeded"],
           bool, 120, "the wait to elapse while paused")
    seen = len(_events(lam, arn))
    statuses, later = _hold(lam, arn, seen)
    assert set(statuses) == {"PAUSED"}, f"after its wait elapsed the paused run read {statuses!r}"
    assert later == [], f"a paused execution's history grew after its wait ended: {later!r}"

    lam.resume_durable_execution(DurableExecutionArn=arn, Reason=resume_reason)
    desc = _until(ctx, lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                  lambda d: d["Status"] in _TERMINAL, 180, "the resumed run to finish")
    assert desc["Status"] == "SUCCEEDED", f"the resumed run ended {desc['Status']!r}"
    assert json.loads(desc["Result"])["done"] == "confirmed:T-400", f"result {desc['Result']!r}"

    events = _events(lam, arn)
    paused = [e for e in events if e["EventType"] == "ExecutionPaused"]
    resumed = [e for e in events if e["EventType"] == "ExecutionResumed"]
    kinds = [e["EventType"] for e in events]
    assert len(paused) == 1 and len(resumed) == 1, f"one pause and one resume, history {kinds!r}"
    got = (paused[0]["ExecutionPausedDetails"].get("Reason", {}).get("Payload"),
           resumed[0]["ExecutionResumedDetails"].get("Reason", {}).get("Payload"))
    assert got == (pause_reason, resume_reason), f"history reasons {got!r}"
    waited = [e["EventId"] for e in events if e["EventType"] == "WaitSucceeded"]
    confirm = [e["EventId"] for e in events
               if e["EventType"] == "StepStarted" and e.get("Name") == "confirm"]
    assert len(waited) == 1 and len(confirm) == 1, f"wait ends {waited!r}, confirm {confirm!r}"
    order = (paused[0]["EventId"], waited[0], resumed[0]["EventId"], confirm[0])
    assert list(order) == sorted(order), (
        f"expected pause, wait end, resume, next step in that order; event ids {order!r}"
    )
    between = [e["EventType"] for e in events if waited[0] < e["EventId"] < resumed[0]["EventId"]]
    assert between == [], f"between the wait end and the resume history holds {between!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
