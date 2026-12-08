"""put-function-event-invoke-config-reads-back-then-overwrites."""
from __future__ import annotations

import io
import json
import time
import zipfile
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-function-event-invoke-config-reads-back-then-overwrites"
GROUP = "async-invocation"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'seen': True}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("relay.py", _SOURCE)
    return buf.getvalue()


def _function(ctx, lam, name: str, role_arn: str) -> str:
    """Create an Active function under ``name`` and return its unqualified ARN."""
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="relay.handler",
                Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # A new role propagates with no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    else:
        raise AssertionError("CreateFunction never accepted the new execution role")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 90})
    return made["FunctionArn"]


def _put(lam, **request):
    """PutFunctionEventInvokeConfig, retried while the role's destination grant propagates."""
    for attempt in range(8):
        try:
            return lam.put_function_event_invoke_config(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            # An inline role policy propagates with no condition to poll.
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("PutFunctionEventInvokeConfig never saw the role's destination grant")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetFunctionEventInvokeConfig returns every member PutFunctionEventInvokeConfig set, and a
    second put that omits the destinations and event age removes them rather than keeping them.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_PutFunctionEventInvokeConfig.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")

    role = ctx.unique_name("sim2real-eic-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    sink_name = ctx.unique_name("sim2real-eic-sink-")
    sink_arn = (f"arn:{lam.meta.partition}:lambda:{ctx.region}:{ctx.account}:"
                f"function:{sink_name}")
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": sink_arn}]}
    iam.put_role_policy(RoleName=role, PolicyName="send-records",
                        PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="send-records"), "NoSuchEntity"))

    made_sink = _function(ctx, lam, sink_name, role_arn)
    assert made_sink == sink_arn, "CreateFunction returned a different ARN for the sink function"
    source = ctx.unique_name("sim2real-eic-src-")
    source_arn = _function(ctx, lam, source, role_arn)

    destinations = {"OnSuccess": {"Destination": sink_arn},
                    "OnFailure": {"Destination": sink_arn}}
    _put(lam, FunctionName=source, MaximumRetryAttempts=1, MaximumEventAgeInSeconds=120,
         DestinationConfig=destinations)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=source),
                             "ResourceNotFoundException"))

    got = lam.get_function_event_invoke_config(FunctionName=source)
    assert got.get("MaximumRetryAttempts") == 1, (
        f"MaximumRetryAttempts read back {got.get('MaximumRetryAttempts')!r}, expected 1")
    assert got.get("MaximumEventAgeInSeconds") == 120, (
        f"MaximumEventAgeInSeconds read back {got.get('MaximumEventAgeInSeconds')!r}, expected 120")
    assert got.get("DestinationConfig") == destinations, (
        f"DestinationConfig read back {got.get('DestinationConfig')!r}, expected {destinations!r}")
    assert got.get("FunctionArn") == f"{source_arn}:$LATEST", (
        "FunctionArn does not name the source function's $LATEST: "
        f"suffix {str(got.get('FunctionArn')).rsplit(':', 1)[-1]!r}")
    first_at = got.get("LastModified")
    assert isinstance(first_at, datetime) and first_at.tzinfo is not None, (
        f"LastModified is not a timestamp: {first_at!r}")

    # A put replaces the whole configuration: what it omits is removed.
    _put(lam, FunctionName=source, MaximumRetryAttempts=0)
    after = lam.get_function_event_invoke_config(FunctionName=source)
    assert after.get("MaximumRetryAttempts") == 0, (
        f"MaximumRetryAttempts read back {after.get('MaximumRetryAttempts')!r} after the "
        "overwrite, expected 0")
    assert "MaximumEventAgeInSeconds" not in after, (
        "the overwrite kept MaximumEventAgeInSeconds "
        f"{after.get('MaximumEventAgeInSeconds')!r}")
    assert after.get("DestinationConfig") == {"OnSuccess": {}, "OnFailure": {}}, (
        f"the overwrite left DestinationConfig {after.get('DestinationConfig')!r}")
    after_at = after.get("LastModified")
    assert isinstance(after_at, datetime) and after_at >= first_at, (
        f"LastModified after the overwrite is {after_at!r}, earlier than {first_at!r} or no "
        "timestamp")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
