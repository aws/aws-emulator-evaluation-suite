"""durable-closed-execution-name-with-other-payload-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-closed-execution-name-with-other-payload-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def weigh_parcel(step_context, grams):
    return {"grams": grams}


@durable_execution
def handler(event, context: DurableContext):
    weighed = context.step(weigh_parcel(event["grams"]))
    if event["grams"] > 1000:
        raise ValueError("parcel too heavy")
    return weighed
'''

_TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"}


def _time_left(ctx, default_s: float = 600.0) -> float:
    """Seconds the runner leaves this check, or ``default_s`` outside a runner's budget."""
    left = ctx.time_left()
    return default_s if left is None else left


def _budget(ctx, want_s: float) -> float:
    """A wait no longer than ``want_s`` and never past the run's remaining time."""
    return max(5.0, min(want_s, _time_left(ctx) - 30.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("parcels.py", _HANDLER)
    return buf.getvalue()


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
                    budget_s: float = 60.0) -> None:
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _make_role(ctx, fn_name: str) -> str:
    """An execution role allowed only the durable checkpoint calls on this one function."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-dbind-role-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*",
    }]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))
    return arn


def _settle_executions(lam, arns: list) -> None:
    """Stop any execution still running and wait until each one is terminal."""
    for arn in arns:
        deadline = time.monotonic() + 60.0
        while True:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
            if status in _TERMINAL:
                break
            if status == "RUNNING":
                lam.stop_durable_execution(DurableExecutionArn=arn)
            if time.monotonic() > deadline:
                raise AssertionError(f"execution still {status!r} after 60s of cleanup")
            time.sleep(2)


def _create_function(ctx, lam, name: str, role_arn: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 90.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="parcels.handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing else is retried.
            if (exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt >= 10
                    or time.monotonic() > deadline):
                raise
            time.sleep(min(2 ** attempt, 10))


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + _budget(ctx, 120.0)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active":
            return
        assert cfg["State"] != "Failed", f"function never became Active: {cfg.get('StateReasonCode')!r}"
        assert time.monotonic() < deadline, f"function still {cfg['State']!r} at the deadline"
        time.sleep(2)


def _arn_shape(ctx, fn: str, execution: str):
    """The durable execution ARN of ``execution`` on ``$LATEST`` of this account's function ``fn``."""
    return re.compile(rf"arn:[a-z-]+:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
                      rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution)}/[A-Za-z0-9_-]+")


def _start(ctx, lam, name: str, execution: str, event: dict) -> str:
    resp = lam.invoke(FunctionName=name, Qualifier="$LATEST", InvocationType="Event",
                      Payload=json.dumps(event).encode(), DurableExecutionName=execution)
    assert resp["StatusCode"] == 202, f"an Event invoke answered {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn")
    assert isinstance(arn, str) and _arn_shape(ctx, name, execution).fullmatch(arn), (
        f"the durable invoke's DurableExecutionArn does not name this function and execution: "
        f"{'absent' if arn is None else f'{len(arn)} chars'}"
    )
    return arn


def _finish(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _budget(ctx, 150.0)
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            if got["Status"] in _TERMINAL:
                return got
            state = got["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            state = "not yet visible"
        assert time.monotonic() < deadline, f"execution still {state!r} at the deadline"
        time.sleep(2)


def _history(lam, arn: str, *, newest_first: bool = False) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "MaxItems": 100, "IncludeExecutionData": True,
              "ReverseOrder": newest_first}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


def _sync(lam, name: str, execution: str, event: dict) -> dict:
    return lam.invoke(FunctionName=name, Qualifier="$LATEST", InvocationType="RequestResponse",
                      Payload=json.dumps(event).encode(), DurableExecutionName=execution)


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn`` draws; an accepted call raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the invoke was accepted: status {out['StatusCode']!r}, "
                         f"same execution {out.get('DurableExecutionArn') == _seen.get('first')!r}")


_seen: dict = {}


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A synchronous invoke naming a durable execution that already ended FAILED, with another payload, is
    DurableExecutionAlreadyStartedException naming that execution and starts nothing, while the same
    payload under that name returns the closed execution and under a fresh name runs to completion.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-execution-idempotency.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_Invoke.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dbind-fn-")
    role_arn = _make_role(ctx, fn)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(ctx, lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    _wait_active(ctx, lam, fn)

    started: list = []
    ctx.on_cleanup(lambda: _settle_executions(lam, started))
    taken = ctx.unique_name("sim2real-dbind-n-")
    heavy = {"grams": 4000}
    first = _start(ctx, lam, fn, taken, heavy)
    started.append(first)
    _seen["first"] = first
    ended = _finish(ctx, lam, first)
    assert (ended["Status"], ended["Error"]["ErrorMessage"]) == ("FAILED", "parcel too heavy"), (
        f"the first execution ended {ended['Status']!r} with {ended.get('Error')!r}"
    )
    before = [e["EventId"] for e in _history(lam, first)]

    light = {"grams": 250}
    code, message = _refusal(lambda: _sync(lam, fn, taken, light))
    prefix = "Execution already started: "
    assert code == "DurableExecutionAlreadyStartedException", (
        f"reusing the failed execution's name with another payload drew {code!r}"
    )
    assert message.startswith(prefix) and _arn_shape(ctx, fn, taken).fullmatch(message[len(prefix):]), (
        f"the refusal's message is not {prefix!r} followed by that execution's ARN ({len(message)} chars)"
    )

    # The same payload under the same name is the idempotent neighbour: it returns the closed execution.
    again = _sync(lam, fn, taken, heavy)
    assert _arn_shape(ctx, fn, taken).fullmatch(again.get("DurableExecutionArn") or ""), (
        "the identical replay's DurableExecutionArn does not name this function and execution"
    )
    assert again["DurableExecutionArn"] == first, "the identical replay did not return the closed execution"
    named = {e["DurableExecutionArn"]: e["Status"]
             for page in lam.get_paginator("list_durable_executions_by_function").paginate(FunctionName=fn)
             for e in page["DurableExecutions"] if e["DurableExecutionName"] == taken}
    assert named == {first: "FAILED"}, f"the name maps to {sorted(named.values())!r} over {len(named)} ARN(s)"
    assert [e["EventId"] for e in _history(lam, first)] == before, "the closed execution's history changed"

    # Positive control: the refused payload under a fresh name starts and completes a new execution.
    other = ctx.unique_name("sim2real-dbind-m-")
    fresh = _sync(lam, fn, other, light)
    started.append(fresh["DurableExecutionArn"])
    assert _arn_shape(ctx, fn, other).fullmatch(fresh["DurableExecutionArn"]), (
        "the fresh execution's DurableExecutionArn does not name this function and its own name"
    )
    assert fresh["DurableExecutionArn"] != first, "the fresh name returned the closed execution's ARN"
    assert json.loads(fresh["Payload"].read()) == light, "the fresh execution did not return its own payload"
    done = _finish(ctx, lam, fresh["DurableExecutionArn"])
    assert done["Status"] == "SUCCEEDED", f"the fresh execution ended {done['Status']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
