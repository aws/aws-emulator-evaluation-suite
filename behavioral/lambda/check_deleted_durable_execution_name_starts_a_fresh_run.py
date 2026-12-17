"""deleted-durable-execution-name-starts-a-fresh-run."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-durable-execution-name-starts-a-fresh-run"
GROUP = "durable-delete"
SERVICES = ["lambda"]

_CODE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def echo(step_context, word):
    return word[::-1]


@durable_execution
def handler(event, context: DurableContext):
    return {"reversed": context.step(echo(event["word"]))}
'''

_LIVE = ("RUNNING", "PAUSING", "PAUSED")
_MISSING = ("ResourceNotFoundException", 404, "Durable Execution does not exist")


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


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("reverse.py", _CODE)
    return buf.getvalue()


def _new_role(ctx, fn: str) -> str:
    """A role for this function alone: its own log group and its own durable checkpoints."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-behav-dname-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    part = arn.split(":")[1]
    statements = [
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:{part}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn}*"},
        {"Effect": "Allow",
         "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
         "Resource": f"arn:{part}:lambda:{ctx.region}:{ctx.account}:function:{fn}*"},
    ]
    iam.put_role_policy(RoleName=name, PolicyName="checkpoint-own",
                        PolicyDocument=json.dumps({"Version": "2012-10-17",
                                                   "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="checkpoint-own"),
        "NoSuchEntity"))
    # fixed-wait: no IAM read reports when an inline policy becomes effective
    time.sleep(8)
    return arn


def _deploy(lam, **kwargs) -> None:
    """CreateFunction, retried with backoff only while the role is not yet assumable."""
    gap = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException"
                    or "cannot be assumed" not in err.get("Message", "") or attempt == 9):
                raise
            time.sleep(gap)
            gap = min(gap * 1.5, 10.0)


def _close(lam, arn: str, reads: int = 25) -> None:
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


def _finished(lam, arn: str, budget_s: float = 120.0) -> dict:
    """GetDurableExecution once the execution has left its open states."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            if last["Status"] not in _LIVE:
                return last
        time.sleep(2)
    raise AssertionError(f"the execution was still open after {budget_s}s: {last!r}")


def _delete(lam, arn: str) -> dict:
    """DeleteDurableExecution; a just-ended execution may briefly still read as open."""
    gap = 2.0
    for attempt in range(10):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException" or attempt == 9:
                raise
            time.sleep(gap)
            gap = min(gap * 1.5, 10.0)
    raise AssertionError("unreachable")


def _error_of(call) -> tuple:
    """(code, HTTP status, message) of the refusal ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _until_missing(lam, arn: str, budget_s: float = 120.0) -> tuple:
    """The refusal of the first read that no longer finds the execution."""
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            return (exc.response["Error"]["Code"],
                    exc.response["ResponseMetadata"]["HTTPStatusCode"],
                    exc.response["Error"].get("Message", ""))
        time.sleep(2)
    raise AssertionError(f"the deleted execution still read back after {budget_s}s")


def _started_events(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        page = lam.get_durable_execution_history(
            DurableExecutionArn=arn, **({"Marker": marker} if marker else {}))
        events.extend(page.get("Events", []))
        marker = page.get("NextMarker")
        if not marker:
            return [e for e in events if e["EventType"] == "ExecutionStarted"]


def _invoke(ctx, lam, fn: str, run_name: str, word: str) -> str:
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         DurableExecutionName=run_name,
                         Payload=json.dumps({"word": word}).encode())
    assert started["StatusCode"] == 202, f"async start answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda a=arn: _close(lam, a))
    return arn


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A deleted durable execution reads, lists its history and deletes as not found, and its name
    then starts a new run under the same ARN whose history and result are only its own.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dname-fn-")
    # Registered first so it runs last, once the role that lets Lambda write logs is gone.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    role = _new_role(ctx, fn)

    _deploy(lam, FunctionName=fn, Runtime="python3.13", Handler="reverse.handler", Role=role,
            Code={"ZipFile": _zip()}, Timeout=30,
            DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
            Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_function(lam, fn))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    run_name = ctx.unique_name("dname-")
    first = _invoke(ctx, lam, fn, run_name, "alpha")
    done = _finished(lam, first)
    assert done["Status"] == "SUCCEEDED", f"the first run ended {done['Status']!r}: {done!r}"
    assert json.loads(done["Result"]) == {"reversed": "ahpla"}, (
        f"the first run returned {done['Result']!r}")
    assert len(_started_events(lam, first)) == 1, "the first run's history lacks one start"

    accepted = _delete(lam, first)
    assert "DeletionRequestTimestamp" in accepted, (
        f"the delete answer has no DeletionRequestTimestamp: {sorted(accepted)!r}")
    got = _until_missing(lam, first)
    assert got == _MISSING, f"read after delete: expected {_MISSING!r}, got {got!r}"
    got = _error_of(lambda: lam.get_durable_execution_history(DurableExecutionArn=first))
    assert got == _MISSING, f"history after delete: expected {_MISSING!r}, got {got!r}"
    got = _error_of(lambda: lam.delete_durable_execution(DurableExecutionArn=first))
    assert got == _MISSING, f"a second delete: expected {_MISSING!r}, got {got!r}"

    second = _invoke(ctx, lam, fn, run_name, "omega")
    assert second == first, "the reused name started a run under a different ARN"
    again = _finished(lam, second)
    assert again["Status"] == "SUCCEEDED", f"the second run ended {again['Status']!r}: {again!r}"
    assert json.loads(again["Result"]) == {"reversed": "agemo"}, (
        f"the second run returned {again['Result']!r}, not its own input's result")
    starts = _started_events(lam, second)
    assert len(starts) == 1, f"the reused name's history holds {len(starts)} starts, expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
