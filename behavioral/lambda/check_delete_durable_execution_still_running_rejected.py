"""delete-durable-execution-still-running-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-durable-execution-still-running-rejected"
GROUP = "durable-delete"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def record(step_context, label):
    return {"label": label}


@durable_execution
def handler(event, context: DurableContext):
    kept = context.step(record(event["label"]))
    context.wait(Duration.from_seconds(int(event["linger"])))
    return kept
'''

_OPEN = ("RUNNING", "PAUSING", "PAUSED")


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


def _bundle() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _SOURCE)
    return buf.getvalue()


def _role_for(ctx, fn: str) -> str:
    """An execution role scoped to this function's own log group and durable checkpoints."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-ddel-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": f"arn:{part}:lambda:{ctx.region}:{ctx.account}:function:{fn}*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="own-checkpoints", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-checkpoints"),
        "NoSuchEntity"))
    # fixed-wait: an inline role policy has no readable state that says it took effect
    time.sleep(8)
    return arn


def _make_function(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the new role cannot yet be assumed."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)


def _stop_if_open(lam, arn: str, reads: int = 25) -> None:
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


def _read_when(lam, arn: str, still, budget_s: float = 120.0) -> dict:
    """GetDurableExecution once its status is outside ``still``; a fresh ARN may read 404 first."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        try:
            seen = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if seen["Status"] not in still:
                return seen
        time.sleep(2)
    raise AssertionError(f"execution status stayed in {still!r} for {budget_s}s: {seen!r}")


def _waiting(lam, arn: str, budget_s: float = 90.0) -> list:
    """The execution's history once it records the start of its wait."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            kinds = [e["EventType"] for e in lam.get_durable_execution_history(
                DurableExecutionArn=arn)["Events"]]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if "WaitStarted" in kinds:
                return kinds
        time.sleep(1)
    raise AssertionError(f"no WaitStarted event within {budget_s}s")


def _accepted_delete(lam, arn: str) -> dict:
    """DeleteDurableExecution of an ended execution; a just-ended status may still read as open."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("unreachable")


def _gone(lam, arn: str, budget_s: float = 120.0) -> tuple:
    """(code, HTTP status, message) of the read that first misses the deleted execution."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            return (exc.response["Error"]["Code"],
                    exc.response["ResponseMetadata"]["HTTPStatusCode"],
                    exc.response["Error"].get("Message", ""))
        time.sleep(2)
    raise AssertionError(f"the deleted execution was still readable after {budget_s}s")


def _refused(call) -> tuple:
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _launch(ctx, lam, fn: str, label: str, linger: int) -> str:
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=ctx.unique_name("ddel-"),
                         Payload=json.dumps({"label": label, "linger": linger}).encode())
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _stop_if_open(lam, a))
    return arn


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteDurableExecution of a still-running execution is refused with a conflict and keeps its
    status and history, while the same delete succeeds once the execution has ended.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-ddel-fn-")
    # Registered first so it runs last, once the role that lets Lambda write logs is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _role_for(ctx, fn)

    _make_function(lam, FunctionName=fn, Runtime="python3.13", Handler="flow.handler", Role=role,
                   Code={"ZipFile": _bundle()}, Timeout=30,
                   DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                   Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    finished = _launch(ctx, lam, fn, "finished", 1)
    ended = _read_when(lam, finished, _OPEN)
    assert ended["Status"] == "SUCCEEDED", (
        f"the short execution ended {ended['Status']!r}: {ended.get('Error')!r}")
    _accepted_delete(lam, finished)
    want = ("ResourceNotFoundException", 404, "Durable Execution does not exist")
    got = _gone(lam, finished)
    assert got == want, f"read of the deleted ended execution: expected {want!r}, got {got!r}"

    open_arn = _launch(ctx, lam, fn, "open", 300)
    before = _waiting(lam, open_arn)
    assert lam.get_durable_execution(DurableExecutionArn=open_arn)["Status"] == "RUNNING", (
        "the long execution left RUNNING before the delete was sent")

    got = _refused(lambda: lam.delete_durable_execution(DurableExecutionArn=open_arn))
    want = ("ResourceConflictException", 409,
            "Durable Execution is not in a terminal state and cannot be deleted.")
    assert got == want, f"delete of a running execution: expected {want!r}, got {got!r}"

    still = lam.get_durable_execution(DurableExecutionArn=open_arn)
    assert still["Status"] == "RUNNING", (
        f"after the refused delete the status is {still['Status']!r}")
    after = [e["EventType"] for e in lam.get_durable_execution_history(
        DurableExecutionArn=open_arn)["Events"]]
    assert after[:len(before)] == before, (
        f"the refused delete changed the history: before {before!r}, after {after!r}")

    lam.stop_durable_execution(DurableExecutionArn=open_arn)
    stopped = _read_when(lam, open_arn, _OPEN)
    assert stopped["Status"] == "STOPPED", f"the stopped execution reads {stopped['Status']!r}"
    accepted = _accepted_delete(lam, open_arn)
    assert "DeletionRequestTimestamp" in accepted, (
        f"the accepted delete carried no DeletionRequestTimestamp: {sorted(accepted)!r}")
    want = ("ResourceNotFoundException", 404, "Durable Execution does not exist")
    got = _gone(lam, open_arn)
    assert got == want, f"read of the stopped and deleted execution: expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
