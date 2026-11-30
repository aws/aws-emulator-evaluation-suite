"""callback-success-with-unissued-callback-id-rejected."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "callback-success-with-unissued-callback-id-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SIGNOFF_SOURCE = '''
import json

from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, step_context):
    return None


@durable_execution
def handler(event, context: DurableContext):
    answer = context.wait_for_callback(
        _hand_off,
        name="release-signoff",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(240)),
    )
    if isinstance(answer, (bytes, bytearray)):
        answer = answer.decode("utf-8")
    if isinstance(answer, str):
        answer = json.loads(answer)
    return {"signoff": answer}
'''

_ANSWER = {"approved": True, "by": "release-board"}
_CALLBACK_ID = re.compile(r"[A-Za-z0-9+/]+={0,2}")

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})
_DURABLE_POLICY = "AWSLambdaBasicDurableExecutionRolePolicy"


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
        zf.writestr("workflow.py", source)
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
    name = ctx.unique_name("sim2real-cbid-role-")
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


def _make_durable_function(ctx, lam, logs, role_arn: str, source: str, prefix: str) -> str:
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="workflow.handler", Code={"ZipFile": _package(source)},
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


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """SendDurableExecutionCallbackSuccess with a well-formed callback id Lambda never issued is
    refused with InvalidParameterValueException, leaving the waiting execution to its real callback.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_SendDurableExecutionCallbackSuccess.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role_arn = _make_role(ctx, iam)
    fn = _make_durable_function(ctx, lam, logs, role_arn, _SIGNOFF_SOURCE, "sim2real-cbid-fn-")

    run_name = ctx.unique_name("release-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b"{}", DurableExecutionName=run_name)
    assert started["StatusCode"] == 202, f"async durable invoke answered {started['StatusCode']!r}"
    arn = started.get("DurableExecutionArn")
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    arn_shape = re.compile(
        rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:function:"
        rf"{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(run_name)}/[A-Za-z0-9_-]+"
    )
    assert isinstance(arn, str) and arn_shape.fullmatch(arn), (
        f"DurableExecutionArn is not this function's $LATEST durable-execution ARN named "
        f"{run_name!r} (got a {type(arn).__name__} of {len(arn or '')} characters)"
    )

    events = _wait_for(lambda: _events(lam, arn, False),
                       lambda evs: any(e["EventType"] == "CallbackStarted" for e in evs),
                       "the CallbackStarted history event")
    issued = next(e["CallbackStartedDetails"]["CallbackId"] for e in events
                  if e["EventType"] == "CallbackStarted")
    assert isinstance(issued, str) and len(issued) <= 1024 and _CALLBACK_ID.fullmatch(issued), (
        f"issued CallbackId is not 1-1024 base64 characters: length {len(issued or '')}"
    )

    # Well-formed by the same CallbackId rule, so only "never issued" separates it from the real one.
    unissued = base64.b64encode(b"release-signoff-from-elsewhere").decode("ascii")
    assert _CALLBACK_ID.fullmatch(unissued), "the made-up id breaks the CallbackId pattern"
    assert unissued != issued, "the made-up id collided with the issued one"
    got = _refusal(lambda: lam.send_durable_execution_callback_success(
        CallbackId=unissued, Result=json.dumps(_ANSWER).encode()))
    assert got == ("InvalidParameterValueException", "Invalid callback id"), (
        f"a callback id Lambda never issued answered {got!r}"
    )

    waiting = lam.get_durable_execution(DurableExecutionArn=arn)
    assert waiting["Status"] == "RUNNING", (
        f"the refused callback moved the execution to {waiting['Status']!r}"
    )
    kinds = [e["EventType"] for e in _events(lam, arn, False)]
    assert "CallbackSucceeded" not in kinds, f"the refused callback was recorded: {kinds!r}"

    lam.send_durable_execution_callback_success(
        CallbackId=issued, Result=json.dumps(_ANSWER).encode())
    final = _wait_for(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                      lambda e: e["Status"] != "RUNNING", "a terminal execution status")
    assert final["Status"] == "SUCCEEDED", f"execution settled at {final['Status']!r}"
    assert json.loads(final["Result"]) == {"signoff": _ANSWER}, (
        f"the issued callback's result should reach the handler, Result was {final['Result']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
