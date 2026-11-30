"""durable-sync-invoke-past-execution-timeout-reports-function-error."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-sync-invoke-past-execution-timeout-reports-function-error"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def lambda_handler(event, context: DurableContext):
    hold = int(event.get("hold", 0))
    if hold:
        context.wait(Duration.from_seconds(hold))
    return {"held": hold}
'''

_EXECUTION_TIMEOUT_S = 10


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


def _role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dsync-role-")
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
    return arn


def _invoke(lam, name: str, hold: int, execution_name: str) -> dict:
    resp = lam.invoke(FunctionName=name, Qualifier="$LATEST", InvocationType="RequestResponse",
                      Payload=json.dumps({"hold": hold}).encode(), DurableExecutionName=execution_name)
    return {
        "StatusCode": resp["StatusCode"],
        "FunctionError": resp.get("FunctionError"),
        "Payload": json.loads(resp["Payload"].read() or b"null"),
        "DurableExecutionArn": resp.get("DurableExecutionArn"),
    }


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A synchronous Invoke of a durable function returns the result when the execution completes
    in time, and reports a function error carrying the timeout when it outlives ExecutionTimeout.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-dsync-fn-")
    log_groups = (f"/aws/lambda/{name}",)
    # Registered before the function exists, so LIFO runs it after the function delete.
    ctx.on_cleanup(lambda: _reap_log_groups(ctx.client("logs"), log_groups))
    role_arn = _role(ctx)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.lambda_handler",
                Code={"ZipFile": _zip(_SOURCE)}, Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": _EXECUTION_TIMEOUT_S, "RetentionPeriodInDays": 1},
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
              lambda c: c["State"] != "Pending", budget_s=120, what="the function leaving Pending")

    quick = _invoke(lam, name, 0, ctx.unique_name("quick-"))
    assert (quick["StatusCode"], quick["FunctionError"], quick["Payload"]) == (200, None, {"held": 0}), (
        f"the in-time synchronous invoke answered {quick!r}"
    )

    late = _invoke(lam, name, 60, ctx.unique_name("late-"))
    expected_error = {"errorMessage": f"Execution timed out after {_EXECUTION_TIMEOUT_S} seconds."}
    assert (late["StatusCode"], late["FunctionError"], late["Payload"]) == (200, "Unhandled", expected_error), (
        f"the synchronous invoke past ExecutionTimeout answered {late!r}, expected 200, "
        f"'Unhandled' and {expected_error!r}"
    )

    timed_out = lam.get_durable_execution(DurableExecutionArn=late["DurableExecutionArn"])
    assert timed_out["Status"] == "TIMED_OUT", f"the late execution reads back {timed_out['Status']!r}"
    assert timed_out["Error"].get("ErrorMessage") == expected_error["errorMessage"], (
        f"the late execution recorded error {timed_out['Error']!r}"
    )
    completed = lam.get_durable_execution(DurableExecutionArn=quick["DurableExecutionArn"])
    assert (completed["Status"], json.loads(completed["Result"])) == ("SUCCEEDED", {"held": 0}), (
        f"the in-time execution reads back {completed['Status']!r} with result {completed.get('Result')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
