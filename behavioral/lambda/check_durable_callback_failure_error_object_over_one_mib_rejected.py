"""durable-callback-failure-error-object-over-one-mib-rejected."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-callback-failure-error-object-over-one-mib-rejected"
GROUP = "durable-callbacks"
SERVICES = ["lambda"]

_MIB = 1024 * 1024
_ACCEPTED_DATA = _MIB - 64

_HANDLER = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration, WaitForCallbackConfig


def _hand_off(callback_id, step_context):
    return None


@durable_execution
def lambda_handler(event, context: DurableContext):
    verdict = context.wait_for_callback(
        _hand_off,
        name="review",
        config=WaitForCallbackConfig(timeout=Duration.from_seconds(600)),
    )
    return {"verdict": verdict}
'''

_ROLE_POLICIES = (
    "AWSLambdaBasicDurableExecutionRolePolicy",
    "AWSLambdaBasicExecutionRole",
)
_DONE = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")
_CALLBACK_ID = re.compile(r"[A-Za-z0-9+/]+={0,2}")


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
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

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


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the error ``call`` raises; success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _until(read, done, *, budget_s: float, every_s: float = 2.0):
    """Re-read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no terminal answer within {budget_s}s; last read {value!r}")
        time.sleep(every_s)


def _history(lam, arn: str) -> list:
    """Every history event of execution ``arn``, with payloads, across all pages."""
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


def _history_once_visible(lam, arn: str):
    """The history, or None while a just-started execution is not yet readable."""
    try:
        return _history(lam, arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _waiting_callback(lam, arn: str) -> str:
    """The CallbackId of the callback the execution opened, in its documented base64 form."""
    def read():
        events = _history_once_visible(lam, arn) or []
        opened = [e for e in events if e["EventType"] == "CallbackStarted"]
        return opened[0]["CallbackStartedDetails"]["CallbackId"] if opened else None

    callback_id = _until(read, lambda v: v is not None, budget_s=240)
    assert isinstance(callback_id, str) and 0 < len(callback_id) <= 1024, (
        f"a CallbackId must be a 1-1024 character string; got {type(callback_id).__name__} "
        f"of length {len(callback_id) if isinstance(callback_id, str) else 'n/a'}"
    )
    assert _CALLBACK_ID.fullmatch(callback_id), (
        f"a CallbackId must be base64 text; its {len(callback_id)} characters include "
        f"{sorted(set(re.sub(r'[A-Za-z0-9+/=]', '', callback_id)))!r}"
    )
    return callback_id


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-dcbsize-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _ROLE_POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"))
    return arn


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("review.py", source)
    return buf.getvalue()


def _create_durable(lam, fn: str, role_arn: str) -> None:
    """Create the durable function, retrying only while its new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="review.lambda_handler", Code={"ZipFile": _zip(_HANDLER)},
                Timeout=30, MemorySize=256, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 900, "RetentionPeriodInDays": 1},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _stop_and_settle(lam, arn: str) -> None:
    """Stop the execution if it still runs, then wait until it reports a terminal status."""
    if lam.get_durable_execution(DurableExecutionArn=arn)["Status"] in _DONE:
        return
    try:
        lam.stop_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: lam.get_durable_execution(DurableExecutionArn=arn)["Status"],
           lambda s: s in _DONE, budget_s=120)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A failure callback whose error object exceeds 1 MiB is refused and leaves the execution
    waiting; a failure just under the limit is accepted and fails the execution with that data.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-dcbsize-")

    role_arn = _role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_durable(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    execution = ctx.unique_name("review-")
    started = lam.invoke(FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
                         Payload=b'{"doc": "q3-report"}', DurableExecutionName=execution)
    arn = started.get("DurableExecutionArn", "")
    arn_form = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{ctx.account}:function:{re.escape(fn)}:"
                rf"\$LATEST/durable-execution/{re.escape(execution)}/[A-Za-z0-9_-]+")
    assert re.fullmatch(arn_form, arn), (
        f"the execution ARN must name this Region, account, function, $LATEST and the execution "
        f"name sent, then an id; got {len(arn)} characters with {arn.count(':')} colons"
    )
    ctx.on_cleanup(_teardown(lambda: _stop_and_settle(lam, arn), "ResourceNotFoundException"))
    callback_id = _waiting_callback(lam, arn)

    oversized = {"ErrorType": "ReviewRejected", "ErrorData": "d" * (_MIB + 1)}
    got = _refusal(lambda: lam.send_durable_execution_callback_failure(
        CallbackId=callback_id, Error=oversized))
    assert got == ("InvalidParameterValueException",
                   f"Error object size must be less than or equal to {_MIB} bytes."), (
        f"a failure callback carrying {_MIB + 1} bytes of ErrorData answered {got!r}"
    )

    still = lam.get_durable_execution(DurableExecutionArn=arn)
    assert still["Status"] == "RUNNING", (
        f"the refused failure must leave the execution waiting; status is {still['Status']!r}"
    )
    failed_events = [e for e in _history(lam, arn) if e["EventType"] == "CallbackFailed"]
    assert failed_events == [], (
        f"the refused failure must record no CallbackFailed event; found {len(failed_events)}"
    )

    accepted = {"ErrorType": "ReviewRejected", "ErrorData": "e" * _ACCEPTED_DATA}
    lam.send_durable_execution_callback_failure(CallbackId=callback_id, Error=accepted)
    final = _until(lambda: lam.get_durable_execution(DurableExecutionArn=arn),
                   lambda e: e["Status"] in _DONE, budget_s=180)
    assert final["Status"] == "FAILED", (
        f"an accepted failure callback must fail the execution; status is {final['Status']!r}"
    )
    recorded = [e for e in _history(lam, arn) if e["EventType"] == "CallbackFailed"]
    assert len(recorded) == 1, f"expected one CallbackFailed event, found {len(recorded)}"
    payload = recorded[0]["CallbackFailedDetails"]["Error"].get("Payload", {})
    assert payload.get("ErrorType") == "ReviewRejected", (
        f"the recorded failure must carry the sent ErrorType; got {payload.get('ErrorType')!r}"
    )
    data = payload.get("ErrorData", "")
    assert data == accepted["ErrorData"], (
        f"the recorded ErrorData must be the {_ACCEPTED_DATA} bytes sent; got {len(data)} bytes "
        f"of {sorted(set(data))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
