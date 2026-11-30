"""stop-durable-execution-error-payload-reaches-history."""
from __future__ import annotations

import datetime
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-durable-execution-error-payload-reaches-history"
GROUP = "state-machine"
SERVICES = ["lambda"]

_APPROVAL_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    verdict = context.wait_for_callback(
        _hand_off,
        name="manager-approval",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(240)),
    )
    return {"verdict": "received"}
'''

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DURABLE_POLICY = "AWSLambdaBasicDurableExecutionRolePolicy"
_STOP_ERROR = {
    "ErrorType": "OrderWithdrawn",
    "ErrorMessage": "the buyer withdrew the order before approval",
    "ErrorData": json.dumps({"orderId": "ord-4471", "reason": "withdrawn"}),
}


def _durable_policy_document(ctx) -> str:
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


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 8, interval_s: float = 2.0,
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("approval.py", source)
    return buf.getvalue()


def _wait_for(read, done, what: str, budget_s: float = 150.0):
    """Re-read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-stoperr-role-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_DURABLE_POLICY,
                        PolicyDocument=_durable_policy_document(ctx))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_DURABLE_POLICY), "NoSuchEntity"))
    return arn


def _make_durable_function(ctx, lam, logs, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-stoperr-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="approval.handler", Code={"ZipFile": _package(_APPROVAL_SOURCE)},
                Timeout=30, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by Lambda; nothing reports when it is.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _wait_for(lambda: lam.get_function_configuration(FunctionName=name)["State"],
              lambda s: s in ("Active", "Failed"), "function Active")
    state = lam.get_function_configuration(FunctionName=name)["State"]
    assert state == "Active", f"durable function settled at {state!r}, expected 'Active'"
    return name


def _events(lam, arn: str, include_data: bool) -> list:
    """Every history event of ``arn``, following NextMarker; empty while the record propagates."""
    found: list = []
    marker = None
    while True:
        kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": include_data,
                  "MaxItems": 100}
        if marker:
            kwargs["Marker"] = marker
        try:
            page = lam.get_durable_execution_history(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and not found:
                return []
            raise
        found.extend(page["Events"])
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """The error a caller hands StopDurableExecution is recorded on the ExecutionStopped history
    event: its full payload when execution data is requested, and only a truncation flag otherwise.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_StopDurableExecution.html
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam)
    fn = _make_durable_function(ctx, lam, logs, role_arn)

    exec_name = ctx.unique_name("order-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b'{"orderId": "ord-4471"}', DurableExecutionName=exec_name)
    assert started["StatusCode"] == 202, f"async durable invoke answered {started['StatusCode']!r}"
    arn = started.get("DurableExecutionArn")
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    arn_shape = re.compile(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
        rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(exec_name)}/[A-Za-z0-9_-]+"
    )
    assert isinstance(arn, str) and arn_shape.fullmatch(arn), (
        f"DurableExecutionArn is not this function's $LATEST durable-execution ARN named "
        f"{exec_name!r} (got a {type(arn).__name__} of {len(arn or '')} characters)"
    )

    # Stop only once the execution is suspended on its callback, so the stop interrupts a wait.
    _wait_for(lambda: _events(lam, arn, False),
              lambda evs: any(e["EventType"] == "CallbackStarted" for e in evs),
              "the CallbackStarted history event")

    stopped = lam.stop_durable_execution(DurableExecutionArn=arn, Error=_STOP_ERROR)
    assert isinstance(stopped.get("StopTimestamp"), datetime.datetime), (
        f"StopDurableExecution StopTimestamp is {type(stopped.get('StopTimestamp')).__name__}, "
        f"expected a timestamp"
    )

    final = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                      lambda e: e["Status"] != "RUNNING", "a terminal execution status")
    assert final["Status"] == "STOPPED", f"stopped execution reports {final['Status']!r}"
    recorded = {k: final.get("Error", {}).get(k) for k in ("ErrorType", "ErrorMessage")}
    assert recorded == {k: _STOP_ERROR[k] for k in ("ErrorType", "ErrorMessage")}, (
        f"GetDurableExecution Error is {recorded!r}, expected the type and message handed to the stop"
    )

    full = _wait_for(lambda: _events(lam, arn, True),
                     lambda evs: any(e["EventType"] == "ExecutionStopped" for e in evs),
                     "the ExecutionStopped history event")
    stops = [e for e in full if e["EventType"] == "ExecutionStopped"]
    assert len(stops) == 1, f"expected one ExecutionStopped event, got {len(stops)}"
    assert full[-1]["EventType"] == "ExecutionStopped", (
        f"ExecutionStopped should close the history, last event is {full[-1]['EventType']!r}"
    )
    assert stops[0].get("Name") == exec_name, (
        f"ExecutionStopped names {stops[0].get('Name')!r}, expected the execution name"
    )
    error = stops[0]["ExecutionStoppedDetails"]["Error"]
    assert error.get("Payload") == _STOP_ERROR, (
        f"ExecutionStoppedDetails.Error.Payload is {error.get('Payload')!r}, expected {_STOP_ERROR!r}"
    )
    assert error.get("Truncated") is False, f"full payload reported Truncated={error.get('Truncated')!r}"

    resolved = [e["EventType"] for e in full
                if e["EventType"] in ("CallbackSucceeded", "CallbackFailed", "ExecutionSucceeded")]
    assert resolved == [], f"a stopped wait must not resolve, history holds {resolved!r}"

    compact = [e for e in _events(lam, arn, False) if e["EventType"] == "ExecutionStopped"]
    assert len(compact) == 1, f"compact history holds {len(compact)} ExecutionStopped events"
    compact_error = compact[0]["ExecutionStoppedDetails"]["Error"]
    assert "Payload" not in compact_error and compact_error.get("Truncated") is True, (
        f"without execution data the stop error should carry only Truncated=True, got {compact_error!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
