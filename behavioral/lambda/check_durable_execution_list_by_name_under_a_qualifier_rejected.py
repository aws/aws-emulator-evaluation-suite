"""durable-execution-list-by-name-under-a-qualifier-rejected."""

from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-list-by-name-under-a-qualifier-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def reversed_words(step_context, words):
    return list(reversed(words))


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"reversed": context.step(reversed_words(event["words"]))}
'''


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("order.py", _WORKFLOW)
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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an answer raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"the listing was answered with {len(result.get('DurableExecutions', []))} execution(s)"
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Listing durable executions by DurableExecutionName under a Qualifier is refused, while the
    name alone and the qualifier alone each find the same finished execution.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dur-qnm-")
    role = ctx.unique_name("sim2real-dur-qnm-role-")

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
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="order.lambda_handler",
                Code={"ZipFile": _package()}, Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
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

    name = ctx.unique_name("order-")
    ran = lam.invoke(FunctionName=fn, Qualifier="$LATEST", DurableExecutionName=name,
                     Payload=json.dumps({"words": ["north", "east", "south"]}).encode())
    body = ran["Payload"].read()
    assert ran["StatusCode"] == 200 and "FunctionError" not in ran, (
        f"the durable invoke answered {ran['StatusCode']!r} {ran.get('FunctionError')!r}"
    )
    assert json.loads(body) == {"reversed": ["south", "east", "north"]}, f"the workflow returned {body[:200]!r}"
    execution_arn = ran.get("DurableExecutionArn", "")
    shape = (rf"arn:{partition}:lambda:{re.escape(ctx.region)}:{ctx.account}:function:"
             rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(name)}/[A-Za-z0-9_-]+")
    assert re.fullmatch(shape, execution_arn), (
        f"the invoke answered a DurableExecutionArn of length {len(execution_arn)}, not one under "
        f"{fn}:$LATEST named {name!r}"
    )
    _until(lambda: lam.get_durable_execution(DurableExecutionArn=execution_arn)["Status"],
           lambda s: s == "SUCCEEDED", "GetDurableExecution status SUCCEEDED")

    by_name = _until(
        lambda: lam.list_durable_executions_by_function(
            FunctionName=fn, DurableExecutionName=name)["DurableExecutions"],
        lambda items: [e["Status"] for e in items] == ["SUCCEEDED"],
        "the name filter listing the execution SUCCEEDED",
    )
    assert by_name[0]["DurableExecutionArn"] == execution_arn, "the name filter listed another execution"
    by_version = _until(
        lambda: [e for e in lam.list_durable_executions_by_function(
            FunctionName=fn, Qualifier="$LATEST")["DurableExecutions"]
            if e["DurableExecutionArn"] == execution_arn],
        lambda items: len(items) == 1,
        "the $LATEST qualifier listing the execution",
    )
    assert by_version[0]["DurableExecutionName"] == name, "the qualifier listed another name"

    got = _refusal(lambda: lam.list_durable_executions_by_function(
        FunctionName=fn, Qualifier="$LATEST", DurableExecutionName=name))
    assert got == ("InvalidParameterValueException",
                   "Cannot filter by DurableExecutionName when both FunctionName and Qualifier "
                   "are provided"), f"filtering by name under a qualifier answered {got!r}"

    again = lam.list_durable_executions_by_function(FunctionName=fn, DurableExecutionName=name)
    assert [e["DurableExecutionArn"] for e in again["DurableExecutions"]] == [execution_arn], (
        f"after the refusal the name filter lists {len(again['DurableExecutions'])} execution(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
