"""durable-chained-invoke-of-a-timed-out-durable-target-reports-timed-out."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-chained-invoke-of-a-timed-out-durable-target-reports-timed-out"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_TARGET_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def lambda_handler(event, context: DurableContext):
    pause = int(event.get("pause", 0))
    if pause:
        context.wait(Duration.from_seconds(pause))
    return {"paused": pause}
'''

_CALLER_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.exceptions import CallableRuntimeError


@durable_execution
def lambda_handler(event, context: DurableContext):
    fast = context.invoke(event["target"], {"pause": 0}, name="fast-call")
    try:
        context.invoke(event["target"], {"pause": 90}, name="slow-call")
        slow = "returned"
    except CallableRuntimeError as exc:
        slow = type(exc).__name__
    return {"fast": fast, "slow": slow}
'''

_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")
_TARGET_TIMEOUT_S = 15


def _managed_document(ctx) -> str:
    """The statements of the AWS-managed AWSLambdaBasicDurableExecutionRolePolicy policy, as an inline policy."""
    return json.dumps({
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
    })


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", source)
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


def _reap_log_groups(logs, names: tuple, *, reads: int = 8, interval_s: float = 3.0,
                     budget_s: float = 45.0) -> None:
    """Delete every log group in ``names`` until ``reads`` consecutive reads find none of them.

    Lambda delivers a finished invocation's log stream several seconds late, recreating the group.
    """
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        present = [n for n in names
                   if any(g["logGroupName"] == n
                          for g in logs.describe_log_groups(logGroupNamePrefix=n)["logGroups"])]
        if present:
            absent = 0
            for name in present:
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
                    f"log groups {present!r} still present after {budget_s}s; {absent} clean reads"
                )
            time.sleep(interval_s)


def _wait_for(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            last = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = None
        if last is not None and done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


def _role(ctx, target_arn_pattern: str) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-durto-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    managed = "AWSLambdaBasicDurableExecutionRolePolicy"
    iam.put_role_policy(RoleName=name, PolicyName=managed,
                        PolicyDocument=_managed_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=managed),
                             "NoSuchEntity"))
    invoke = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                       "Resource": target_arn_pattern}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="invoke-target", PolicyDocument=json.dumps(invoke))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="invoke-target"),
                             "NoSuchEntity"))
    return arn


def _function(ctx, name: str, role_arn: str, source: str, execution_timeout: int) -> None:
    lam = ctx.client("lambda")
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.lambda_handler",
                Code={"ZipFile": _zip(source)}, Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": execution_timeout, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A freshly created role is not assumable by Lambda until IAM propagates it.
            waiting = "cannot be assumed" in exc.response["Error"].get("Message", "")
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or not waiting:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=name),
              lambda c: c["State"] != "Pending", budget_s=120, what=f"{name} leaving Pending")
    state = lam.get_function_configuration(FunctionName=name)["State"]
    assert state == "Active", f"function {name} settled in state {state!r}, expected 'Active'"


def _history(lam, arn: str) -> list:
    events, marker = [], None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
        if marker:
            kwargs["Marker"] = marker
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return events


def _executions(lam, function_name: str) -> list:
    found, marker = [], None
    while True:
        kwargs = {"FunctionName": function_name}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page["DurableExecutions"])
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A chained invoke whose durable target outlives its ExecutionTimeout is recorded as timed out,
    with the target's own timeout error, while a chained invoke of the same target that completes
    is recorded as succeeded; the caller catches the timeout and still succeeds.
    """
    lam = ctx.client("lambda")
    target = ctx.unique_name("sim2real-durto-target-")
    caller = ctx.unique_name("sim2real-durto-caller-")
    log_groups = (f"/aws/lambda/{target}", f"/aws/lambda/{caller}")
    # Registered before any function exists, so LIFO runs it after every function delete.
    ctx.on_cleanup(lambda: _reap_log_groups(ctx.client("logs"), log_groups))
    target_pattern = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{target}*"
    role_arn = _role(ctx, target_pattern)

    _function(ctx, target, role_arn, _TARGET_SOURCE, _TARGET_TIMEOUT_S)
    version = lam.publish_version(FunctionName=target)["Version"]
    _function(ctx, caller, role_arn, _CALLER_SOURCE, 600)

    run_name = ctx.unique_name("run-")
    lam.invoke(FunctionName=caller, Qualifier="$LATEST", InvocationType="Event",
               Payload=json.dumps({"target": f"{target}:{version}"}).encode(),
               DurableExecutionName=run_name)
    caller_arn = _wait_for(
        lambda: next((e["DurableExecutionArn"] for e in _executions(lam, caller)
                      if e["DurableExecutionName"] == run_name), None),
        lambda a: True, budget_s=60, what="the caller's execution being listed")
    final = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=caller_arn),
                      lambda e: e["Status"] in _TERMINAL, budget_s=240,
                      what="the caller's execution reaching a terminal status")
    assert final["Status"] == "SUCCEEDED", (
        f"caller ended {final['Status']!r} with error {final.get('Error')!r}, expected SUCCEEDED"
    )
    result = json.loads(final["Result"])
    assert result["fast"] == {"paused": 0}, f"fast chained call returned {result['fast']!r}"

    events = _history(lam, caller_arn)
    kinds = [e["EventType"] for e in events]
    succeeded = [e for e in events if e["EventType"] == "ChainedInvokeSucceeded"]
    timed_out = [e for e in events if e["EventType"] == "ChainedInvokeTimedOut"]
    assert len(succeeded) == 1 and len(timed_out) == 1, (
        f"expected one ChainedInvokeSucceeded and one ChainedInvokeTimedOut, history was {kinds!r}; "
        f"caller result {result!r}"
    )
    assert timed_out[0].get("Name") == "slow-call", (
        f"the timed-out chained invoke was named {timed_out[0].get('Name')!r}, expected 'slow-call'"
    )
    reported = timed_out[0]["ChainedInvokeTimedOutDetails"]["Error"]["Payload"]

    target_runs = _wait_for(lambda: _executions(lam, target),
                            lambda runs: len(runs) == 2 and all(r["Status"] in _TERMINAL for r in runs),
                            budget_s=60, what="both target executions terminal")
    statuses = sorted(r["Status"] for r in target_runs)
    assert statuses == ["SUCCEEDED", "TIMED_OUT"], (
        f"target executions ended {statuses!r}, expected one SUCCEEDED and one TIMED_OUT"
    )
    slow_run = next(r for r in target_runs if r["Status"] == "TIMED_OUT")
    target_error = lam.get_durable_execution(DurableExecutionArn=slow_run["DurableExecutionArn"])["Error"]
    expected_report = {"ErrorType": "ChainedInvoke.Timeout",
                       "ErrorMessage": f"CHAINED_INVOKE timed out after {_TARGET_TIMEOUT_S} seconds."}
    assert reported == expected_report, (
        f"ChainedInvokeTimedOutDetails.Error.Payload was {reported!r}, expected {expected_report!r}"
    )
    expected_target = f"Execution timed out after {_TARGET_TIMEOUT_S} seconds."
    assert target_error.get("ErrorMessage") == expected_target, (
        f"the timed-out target recorded {target_error!r}, expected message {expected_target!r}"
    )
    assert result["slow"] == "CallableRuntimeError", (
        f"the caller's slow chained call ended as {result['slow']!r}, expected a caught failure"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
