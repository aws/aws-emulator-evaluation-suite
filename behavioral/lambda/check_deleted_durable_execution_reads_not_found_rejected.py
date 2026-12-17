"""deleted-durable-execution-reads-not-found-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-durable-execution-reads-not-found-rejected"
GROUP = "durable-executions"
SERVICES = ["lambda"]

#: Bounds for the execution to finish, and for its asynchronous deletion to complete.
FINISH_WAIT_S = 180
DELETE_WAIT_S = 180
#: Bound for the listing and the history to show a just-finished execution.
LIST_WAIT_S = 60

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def add_offset(step_context, base):
    return base + 100


@durable_execution
def handler(event, context: DurableContext):
    return {"shifted": context.step(add_offset(event["n"]))}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


def _status(lam, arn: str):
    """The execution's Status, or None once it reads as not found."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _poll(read, done, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _delete_execution(lam, arn: str):
    """DeleteDurableExecution, retried while a just-finished execution still reads as open."""
    for attempt in range(8):
        try:
            return lam.delete_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException":
                raise
            # Terminal status is eventually consistent; the guide says to try again later.
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("DeleteDurableExecution kept answering ResourceConflictException")


def _listed_arns(lam, fn: str) -> list:
    """Every execution ARN ListDurableExecutionsByFunction returns for ``fn``, across pages."""
    arns = []
    for page in lam.get_paginator("list_durable_executions_by_function").paginate(
            FunctionName=fn, Qualifier="$LATEST"):
        arns += [e["DurableExecutionArn"] for e in page.get("DurableExecutions", [])]
    return arns


def _event_types(lam, arn: str) -> set:
    """The EventType of every event GetDurableExecutionHistory returns for ``arn``."""
    types = set()
    for page in lam.get_paginator("get_durable_execution_history").paginate(
            DurableExecutionArn=arn):
        types |= {e["EventType"] for e in page["Events"]}
    return types


def _close_execution(lam, arn: str) -> None:
    """Stop the execution if it is still open, then delete it."""
    status = _status(lam, arn)
    if status is None:
        return
    if status not in _TERMINAL and status != "DELETING":
        _teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                  "ResourceNotFoundException")()
        _poll(lambda: _status(lam, arn), lambda s: s is None or s in _TERMINAL, 60,
              "a terminal status after stop")
    _teardown(lambda: _delete_execution(lam, arn), "ResourceNotFoundException")()


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _durable_function(ctx, lam, iam, logs) -> str:
    """A durable function on a role of its own, Active."""
    role = ctx.unique_name("sim2real-ddel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    permissions = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                   "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-run",
                        PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-run"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-ddel-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # A new role propagates with no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("CreateFunction never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return fn


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a finished durable execution is deleted, reading it, its history or deleting it again
    is refused with ResourceNotFoundException and the listing drops it, where before the delete it
    read back with its result, was listed and had a history.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))

    name = ctx.unique_name("del-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=json.dumps({"n": 21}).encode(), DurableExecutionName=name)
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(lambda: _close_execution(lam, arn))

    # Positive control: the finished execution reads back with its result.
    status = _poll(lambda: _status(lam, arn), lambda s: s in _TERMINAL, FINISH_WAIT_S,
                   "a terminal execution status")
    assert status == "SUCCEEDED", f"the execution ended {status!r}, expected 'SUCCEEDED'"
    done = lam.get_durable_execution(DurableExecutionArn=arn)
    assert done["DurableExecutionName"] == name, (
        f"GetDurableExecution named the execution {done['DurableExecutionName']!r}")
    assert json.loads(done["Result"]) == {"shifted": 121}, (
        f"the execution's Result was {done.get('Result')!r}, expected {{'shifted': 121}}")
    # The same reads that are refused after the delete succeed before it.
    assert arn in _poll(lambda: _listed_arns(lam, fn), lambda arns: arn in arns, LIST_WAIT_S,
                        "ListDurableExecutionsByFunction listing the finished execution"), (
        "ListDurableExecutionsByFunction did not list the finished execution")
    types = _poll(lambda: _event_types(lam, arn), lambda t: "ExecutionSucceeded" in t,
                  LIST_WAIT_S, "GetDurableExecutionHistory holding ExecutionSucceeded")
    assert {"ExecutionStarted", "ExecutionSucceeded"} <= types, (
        f"GetDurableExecutionHistory returned event types {sorted(types)!r}")

    deleted = _delete_execution(lam, arn)
    assert "DeletionRequestTimestamp" in deleted, (
        f"DeleteDurableExecution returned no DeletionRequestTimestamp: {sorted(deleted)!r}")

    _poll(lambda: _status(lam, arn), lambda s: s is None, DELETE_WAIT_S,
          "GetDurableExecution reading the deleted execution as not found")
    missing = "Durable Execution does not exist"
    got = _refusal(lambda: lam.get_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceNotFoundException", missing), (
        f"GetDurableExecution on the deleted execution answered {got!r}")
    got = _refusal(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn))
    assert got == ("ResourceNotFoundException", missing), (
        f"GetDurableExecutionHistory on the deleted execution answered {got!r}")
    got = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=arn))
    assert got == ("ResourceNotFoundException", missing), (
        f"a second DeleteDurableExecution answered {got!r}")

    assert arn not in _listed_arns(lam, fn), (
        "ListDurableExecutionsByFunction still lists the deleted execution")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
