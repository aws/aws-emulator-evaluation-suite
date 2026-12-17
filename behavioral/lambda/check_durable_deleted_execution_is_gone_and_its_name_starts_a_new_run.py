"""durable-deleted-execution-is-gone-and-its-name-starts-a-new-run."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-deleted-execution-is-gone-and-its-name-starts-a-new-run"
GROUP = "durable-delete"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    return {"run": event.get("run")}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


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


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", source)
    return buf.getvalue()


def _make_function(ctx, lam, iam, logs) -> str:
    """A durable Python function behind a role of its own, Active."""
    role = ctx.unique_name("sim2real-behav-dgone-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grants = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                   "lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="durable-runtime",
                        PolicyDocument=json.dumps(grants))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="durable-runtime"),
        "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-behav-dgone-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="gate.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # A new role becomes assumable by Lambda only after IAM propagates it.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("Lambda never accepted the freshly created execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return fn


def _status(lam, arn: str) -> dict:
    return lam.get_durable_execution(DurableExecutionArn=arn, IncludeExecutionData=True)




def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; an accepted call raises instead."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was accepted, answering {out!r}")


GONE = ("ResourceNotFoundException", "Durable Execution does not exist")


def _finish(lam, fn: str, name: str, run_label: str) -> tuple:
    """Run one named execution to its end; return its ARN and final description."""
    arn = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                     Payload=json.dumps({"run": run_label}).encode(),
                     DurableExecutionName=name)["DurableExecutionArn"]
    # A run started under a reused name can read as not found until it becomes visible.
    final = _wait_for(lambda: _read_error(lambda: _status(lam, arn)),
                      lambda v: v[0] == "present" and v[1]["Status"] in _TERMINAL, 180,
                      f"a terminal status for run {run_label!r}")
    return arn, final[1]


def _delete_when_settled(lam, arn: str) -> None:
    """Delete a just-finished execution; its terminal status can lag, which answers a conflict."""
    for attempt in range(8):
        try:
            lam.delete_durable_execution(DurableExecutionArn=arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceConflictException":
                raise
            time.sleep(min(2 ** attempt, 20))
    raise AssertionError("DeleteDurableExecution kept answering a conflict after the run ended")


def _read_error(call):
    """``("present", value)`` while ``call()`` answers, else the error's ``(code, message)``."""
    try:
        return "present", call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A deleted durable execution is unreadable, its history too, and a second delete is refused;
    invoking with its name again starts a new run under the same ARN with the new input.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-delete.html
    """
    lam = ctx.client("lambda")
    fn = _make_function(ctx, lam, ctx.client("iam"), ctx.client("logs"))
    name = ctx.unique_name("reused-")

    first_arn, first = _finish(lam, fn, name, "first")
    # Both runs share one ARN, so one delete clears whichever run holds it at the end.
    ctx.on_cleanup(_teardown(lambda: _delete_when_settled(lam, first_arn),
                             "ResourceNotFoundException"))
    assert first["Status"] == "SUCCEEDED", (
        f"the first run ended {first['Status']!r} with error {first.get('Error')!r}")
    assert json.loads(first["Result"]) == {"run": "first"}, (
        f"the first run returned {first['Result']!r}")

    _delete_when_settled(lam, first_arn)
    read = _wait_for(lambda: _read_error(lambda: _status(lam, first_arn)),
                     lambda v: v[0] != "present", 180, "the deletion finishing")
    assert read == GONE, f"reading the deleted execution answered {read!r}"
    history = _wait_for(
        lambda: _read_error(
            lambda: lam.get_durable_execution_history(DurableExecutionArn=first_arn)),
        lambda v: v[0] != "present", 180, "the deleted execution's history going away")
    assert history == GONE, f"reading the deleted execution's history answered {history!r}"
    again = _refusal(lambda: lam.delete_durable_execution(DurableExecutionArn=first_arn))
    assert again == GONE, f"deleting the deleted execution again answered {again!r}"

    second_arn, second = _finish(lam, fn, name, "second")
    assert second_arn == first_arn, (
        "a run under the deleted execution's name did not reuse its ARN "
        f"({len(second_arn)} vs {len(first_arn)} characters)")
    assert second["Status"] == "SUCCEEDED", (
        f"the second run ended {second['Status']!r} with error {second.get('Error')!r}")
    assert json.loads(second["Result"]) == {"run": "second"}, (
        f"the second run returned {second['Result']!r}, not its own input")
    assert json.loads(second["InputPayload"]) == {"run": "second"}, (
        f"the second run's InputPayload is {second.get('InputPayload')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
