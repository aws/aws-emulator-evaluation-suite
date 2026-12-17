"""durable-execution-list-filters-converge-to-the-status-get-reports."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-list-filters-converge-to-the-status-get-reports"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step
from aws_durable_execution_sdk_python.config import Duration


@durable_step
def product(step_context, factors):
    out = 1
    for f in factors:
        out *= f
    return out


@durable_execution
def lambda_handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(event["pause_s"]))
    return {"product": context.step(product(event["factors"]))}
'''


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flow.py", _WORKFLOW)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _until(read, done, what: str, budget_s: float = 90.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _listed(lam, fn: str, **filters) -> list:
    out = []
    for page in lam.get_paginator("list_durable_executions_by_function").paginate(
        FunctionName=fn, **filters
    ):
        out.extend(page["DurableExecutions"])
    return out


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once GetDurableExecution reports an execution SUCCEEDED, the per-function listing converges:
    the SUCCEEDED filter returns it with the same fields, and the RUNNING filter lists a sibling
    execution that is still waiting but no longer the finished one.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dur-lst-")
    role = ctx.unique_name("sim2real-dur-lst-role-")

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    checkpointing = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
        "Resource": [fn_arn, f"{fn_arn}:*"]}]}
    iam.put_role_policy(RoleName=role, PolicyName="checkpoint",
                        PolicyDocument=json.dumps(checkpointing))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="checkpoint"),
                             "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))

    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="flow.lambda_handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role takes a few seconds to become assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
           lambda s: s == "Active", "function State Active")

    shape_head = (rf"arn:{partition}:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
                  rf"{re.escape(fn)}:\$LATEST/durable-execution/")

    def _start(name: str, payload: dict) -> str:
        started = lam.invoke(
            FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
            DurableExecutionName=name, Payload=json.dumps(payload).encode(),
        )
        assert started["StatusCode"] == 202, (
            f"the asynchronous start answered {started['StatusCode']!r}"
        )
        arn = started.get("DurableExecutionArn", "")
        assert re.fullmatch(shape_head + rf"{re.escape(name)}/[A-Za-z0-9_-]+", arn), (
            f"the start answered a DurableExecutionArn of length {len(arn)}, not one under "
            f"{fn}:$LATEST named {name!r}"
        )
        return arn

    def _read(arn: str):
        # An execution started asynchronously may not be readable yet.
        try:
            return lam.get_durable_execution(DurableExecutionArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return None

    def _stop_held(arn: str) -> None:
        # The held execution waits far longer than the check; stop it and let it finish stopping
        # before the function it runs on is deleted.
        state = _read(arn)
        if state is None:
            return
        if state["Status"] in ("RUNNING", "PAUSING", "PAUSED"):
            lam.stop_durable_execution(DurableExecutionArn=arn)
        _until(lambda: (_read(arn) or {"Status": "STOPPED"})["Status"],
               lambda s: s in ("STOPPED", "SUCCEEDED", "FAILED", "TIMED_OUT"),
               "the held execution ending", budget_s=55.0)

    held_name = ctx.unique_name("held-")
    held_arn = _start(held_name, {"factors": [1], "pause_s": 240})
    ctx.on_cleanup(lambda: _stop_held(held_arn))

    name = ctx.unique_name("run-")
    factors = [3, 7, 11]
    execution_arn = _start(name, {"factors": factors, "pause_s": 2})

    detail = _until(lambda: _read(execution_arn),
                    lambda d: d is not None and d["Status"] == "SUCCEEDED",
                    "GetDurableExecution status SUCCEEDED")
    assert json.loads(detail["Result"]) == {"product": 3 * 7 * 11}, (
        f"the execution returned {detail.get('Result')!r}, not the product {3 * 7 * 11}"
    )

    def _mine(**filters) -> list:
        return [e for e in _listed(lam, fn, **filters)
                if e["DurableExecutionArn"] in (execution_arn, held_arn)]

    done = _until(lambda: _mine(Statuses=["SUCCEEDED"]),
                  lambda items: [e["DurableExecutionArn"] for e in items] == [execution_arn],
                  "the SUCCEEDED listing of the finished execution alone")
    item = done[0]
    assert (item["DurableExecutionName"], item["Status"]) == (name, "SUCCEEDED"), (
        f"the SUCCEEDED filter listed name={item['DurableExecutionName']!r} status={item['Status']!r}"
    )
    assert (item["StartTimestamp"], item.get("EndTimestamp")) == (
        detail["StartTimestamp"], detail.get("EndTimestamp")
    ), (
        f"listed start/end {item['StartTimestamp']!r}/{item.get('EndTimestamp')!r} differ from "
        f"GetDurableExecution's {detail['StartTimestamp']!r}/{detail.get('EndTimestamp')!r}"
    )

    def _running_names() -> list:
        return sorted(e["DurableExecutionName"] for e in _mine(Statuses=["RUNNING"]))

    _until(_running_names, lambda names: names == [held_name],
           "the RUNNING filter listing the waiting execution and not the finished one")
    for _ in range(3):
        running = _running_names()
        assert running == [held_name], (
            f"the RUNNING filter listed {running!r}, not only the waiting execution {held_name!r}"
        )
        still = [e["DurableExecutionName"] for e in _mine(Statuses=["SUCCEEDED"])]
        assert still == [name], f"the SUCCEEDED filter listed {still!r}, not only {name!r}"

    by_name = _listed(lam, fn, DurableExecutionName=name)
    assert [(e["DurableExecutionArn"], e["Status"]) for e in by_name] == [
        (execution_arn, "SUCCEEDED")
    ], f"the name listing holds {[(e['DurableExecutionName'], e['Status']) for e in by_name]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
