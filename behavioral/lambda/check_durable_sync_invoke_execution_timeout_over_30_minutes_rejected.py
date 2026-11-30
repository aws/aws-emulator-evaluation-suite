"""durable-sync-invoke-execution-timeout-over-30-minutes-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-sync-invoke-execution-timeout-over-30-minutes-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_ECHO = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"order": event["order"], "accepted": True}
'''

_ROLE_POLICIES = (
    "AWSLambdaBasicDurableExecutionRolePolicy",
    "AWSLambdaBasicExecutionRole",
)
# Synchronous invocation of a durable function is capped at 30 minutes of execution timeout.
_SYNC_CAP_S = 1800
_REFUSAL = (
    "InvalidParameterValueException",
    "You cannot synchronously invoke a durable function with an executionTimeout greater than "
    "30 minutes.",
)


_INLINE_DOCUMENTS = {
    "AWSLambdaBasicDurableExecutionRolePolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    }
}


_MANAGED_POLICY_ARNS = {"AWSLambdaBasicExecutionRole": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}

def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")

def _grant_policy(iam, ctx, role: str, name: str) -> None:
    """Attach ``name`` by ARN when it is a common AWS-managed service-role policy, else put it inline."""
    if name in _MANAGED_POLICY_ARNS:
        iam.attach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=_inline_document(ctx, name))


def _revoke_policy(iam, ctx, role: str, name: str) -> None:
    """Undo ``_grant_policy``: detach the managed policy or delete the inline one."""
    if name in _MANAGED_POLICY_ARNS:
        iam.detach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.delete_role_policy(RoleName=role, PolicyName=name)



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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the invocation to be refused, but it returned {result!r}")


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("order.py", source)
    return buf.getvalue()


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dsync-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _ROLE_POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"
        ))
    return arn


def _function(ctx, role_arn: str, execution_timeout: int) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-dsync-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    # Lambda may refuse a role it cannot assume yet; that clears within seconds.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="order.lambda_handler",
                Code={"ZipFile": _zip(_ECHO)},
                Timeout=30,
                MemorySize=256,
                DurableConfig={"ExecutionTimeout": execution_timeout, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _set_execution_timeout(lam, fn: str, seconds: int) -> None:
    lam.update_function_configuration(
        FunctionName=fn, DurableConfig={"ExecutionTimeout": seconds, "RetentionPeriodInDays": 1}
    )
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    got = lam.get_function_configuration(FunctionName=fn)["DurableConfig"]["ExecutionTimeout"]
    assert got == seconds, f"ExecutionTimeout reads {got!r} after setting it to {seconds}"


def _sync(lam, fn: str, execution_name: str, order: str):
    return lam.invoke(
        FunctionName=fn,
        Qualifier="$LATEST",
        DurableExecutionName=execution_name,
        Payload=json.dumps({"order": order}).encode(),
    )


def _await_terminal(ctx, lam, arn: str) -> dict:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 30.0)))
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            if got["Status"] in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"):
                return got
        except ClientError as exc:
            # The execution record can trail the accepted asynchronous start briefly.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError("the asynchronous durable execution never reached a terminal status")
        time.sleep(2)


def _execution_names(lam, fn: str) -> list:
    names: list = []
    kwargs = {"FunctionName": fn, "Qualifier": "$LATEST"}
    while True:
        page = lam.list_durable_executions_by_function(**kwargs)
        names.extend(e["DurableExecutionName"] for e in page["DurableExecutions"])
        if not page.get("NextMarker"):
            return names
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A synchronous Invoke of a durable function whose ExecutionTimeout exceeds 30 minutes is
    refused before any execution starts, while 1800 s is invoked synchronously; lowering the
    timeout to 1800 s lets the same call, with the same execution name, run and return its result.
    """
    lam = ctx.client("lambda")
    fn = _function(ctx, _role(ctx), _SYNC_CAP_S)

    control = _sync(lam, fn, ctx.unique_name("sim2real-dsync-ctl-"), "control-order")
    assert control["StatusCode"] == 200, f"control synchronous invoke returned {control['StatusCode']!r}"
    assert "FunctionError" not in control, f"control invoke reported {control.get('FunctionError')!r}"
    control_body = json.loads(control["Payload"].read())
    assert control_body == {"order": "control-order", "accepted": True}, (
        f"at ExecutionTimeout {_SYNC_CAP_S} the synchronous invoke returned {control_body!r}"
    )

    _set_execution_timeout(lam, fn, _SYNC_CAP_S + 1)
    refused_name = ctx.unique_name("sim2real-dsync-over-")
    got = _refusal(lambda: _sync(lam, fn, refused_name, "refused-order"))
    assert got == _REFUSAL, (
        f"synchronous invoke at ExecutionTimeout {_SYNC_CAP_S + 1} returned {got!r}, "
        f"expected {_REFUSAL!r}"
    )
    event_name = ctx.unique_name("sim2real-dsync-evt-")
    async_start = lam.invoke(
        FunctionName=fn,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=event_name,
        Payload=json.dumps({"order": "event-order"}).encode(),
    )
    assert async_start["StatusCode"] == 202, (
        f"an asynchronous start at the same timeout returned {async_start['StatusCode']!r}, not 202"
    )
    event_arn = async_start.get("DurableExecutionArn", "")
    arn_pattern = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                   rf"function:{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(event_name)}/"
                   r"[A-Za-z0-9_-]+")
    assert re.fullmatch(arn_pattern, event_arn), (
        f"the asynchronous start returned a DurableExecutionArn of length {len(event_arn)} that is "
        f"not the function's $LATEST execution named {event_name!r}"
    )
    finished = _await_terminal(ctx, lam, event_arn)
    assert finished["Status"] == "SUCCEEDED", (
        f"the asynchronous execution at ExecutionTimeout {_SYNC_CAP_S + 1} ended "
        f"{finished['Status']!r}, not SUCCEEDED"
    )
    names = _execution_names(lam, fn)
    assert refused_name not in names, (
        f"the refused synchronous invoke still started an execution: {names.count(refused_name)} "
        f"execution(s) carry its name"
    )

    _set_execution_timeout(lam, fn, _SYNC_CAP_S)
    restored = _sync(lam, fn, refused_name, "refused-order")
    assert restored["StatusCode"] == 200, f"restored invoke returned {restored['StatusCode']!r}"
    restored_body = json.loads(restored["Payload"].read())
    assert restored_body == {"order": "refused-order", "accepted": True}, (
        f"after lowering ExecutionTimeout the same invoke returned {restored_body!r}"
    )
    names = _execution_names(lam, fn)
    assert names.count(refused_name) == 1, (
        f"the restored invoke should start exactly one execution under the formerly refused name, "
        f"found {names.count(refused_name)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
