"""durable-sync-invoke-over-execution-limit-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-sync-invoke-over-execution-limit-rejected"
GROUP = "invocation-mode"
SERVICES = ["lambda"]

_LONG_EXECUTION_S = 1801
_SHORT_EXECUTION_S = 1800

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"echo": event["token"]}
'''


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the resource's own not-found codes mean gone."""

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


def _poll(read, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _role(ctx, iam, fn_name: str) -> str:
    name = ctx.unique_name("sim2real-durmode-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}*"},
            {"Effect": "Allow",
             "Action": ["lambda:CheckpointDurableExecution", "lambda:GetDurableExecutionState"],
             "Resource": f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn_name}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="durable", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="durable"), "NoSuchEntity"))
    return arn


def _create_function(ctx, lam, fn_name: str, role_arn: str) -> None:
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn,
                Handler="app.lambda_handler", Code={"ZipFile": _zip(_HANDLER)},
                Timeout=30, MemorySize=128,
                DurableConfig={"ExecutionTimeout": _LONG_EXECUTION_S, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            # A new role is not assumable until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _executions_named(lam, fn_name: str, execution_name: str) -> list:
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": fn_name}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found += [e for e in page["DurableExecutions"]
                  if e["DurableExecutionName"] == execution_name]
        marker = page.get("NextMarker")
        if not marker:
            return found


def _invoke_sync(lam, fn_name: str, execution_name: str, token: str):
    return lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="RequestResponse",
        DurableExecutionName=execution_name, Payload=json.dumps({"token": token}).encode(),
    )


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A durable function whose execution timeout exceeds 30 minutes refuses a RequestResponse
    invoke and starts no execution, while an Event invoke runs it; once the timeout is
    lowered the same synchronous invoke succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/durable-invoking.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-durmode-")

    role_arn = _role(ctx, iam, fn_name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    _create_function(ctx, lam, fn_name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    # Positive control: the same function runs when invoked asynchronously.
    async_name = ctx.unique_name("async-")
    async_token = ctx.unique_name("tok-")
    accepted = lam.invoke(
        FunctionName=fn_name, Qualifier="$LATEST", InvocationType="Event",
        DurableExecutionName=async_name, Payload=json.dumps({"token": async_token}).encode(),
    )
    assert accepted["StatusCode"] == 202, f"Event invoke answered {accepted['StatusCode']!r}, not 202"
    listed = _poll(lambda: _executions_named(lam, fn_name, async_name), lambda v: len(v) == 1,
                   budget_s=60, what="the asynchronous execution in the function's list")
    done = _poll(
        lambda: lam.get_durable_execution(DurableExecutionArn=listed[0]["DurableExecutionArn"]),
        lambda e: e["Status"] in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"),
        budget_s=120, what="a terminal status for the asynchronous execution")
    assert done["Status"] == "SUCCEEDED", f"asynchronous execution ended {done['Status']!r}"
    assert json.loads(done["Result"]) == {"echo": async_token}, (
        f"asynchronous execution returned {done.get('Result')!r}, expected the echoed token")

    sync_name = ctx.unique_name("sync-")
    sync_token = ctx.unique_name("tok-")
    got = _error(lambda: _invoke_sync(lam, fn_name, sync_name, sync_token))
    assert got == (
        "InvalidParameterValueException",
        "You cannot synchronously invoke a durable function with an executionTimeout greater"
        " than 30 minutes.",
    ), (
        f"a synchronous invoke over the execution limit was refused with {got!r}")
    assert _executions_named(lam, fn_name, sync_name) == [], (
        "the refused synchronous invoke still started a durable execution")

    lam.update_function_configuration(
        FunctionName=fn_name,
        DurableConfig={"ExecutionTimeout": _SHORT_EXECUTION_S, "RetentionPeriodInDays": 1})
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    cfg = lam.get_function_configuration(FunctionName=fn_name)
    assert cfg["DurableConfig"]["ExecutionTimeout"] == _SHORT_EXECUTION_S, (
        f"execution timeout reads {cfg['DurableConfig']!r} after the update")

    answered = _invoke_sync(lam, fn_name, sync_name, sync_token)
    assert answered["StatusCode"] == 200, f"synchronous invoke answered {answered['StatusCode']!r}"
    assert "FunctionError" not in answered, f"function errored: {answered['Payload'].read()!r}"
    body = json.loads(answered["Payload"].read())
    assert body == {"echo": sync_token}, f"synchronous invoke returned {body!r}, expected the token"
    # The listed status converges after the synchronous answer returns.
    ran = _poll(lambda: _executions_named(lam, fn_name, sync_name),
                lambda v: len(v) == 1 and v[0]["Status"] != "RUNNING",
                budget_s=60, what="a terminal listed status for the synchronous execution")
    assert ran[0]["Status"] == "SUCCEEDED", (
        f"the synchronous execution is listed as {ran[0]['Status']!r}, expected SUCCEEDED")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
