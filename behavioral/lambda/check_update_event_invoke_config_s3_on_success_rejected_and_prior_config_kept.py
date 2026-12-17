"""update-event-invoke-config-s3-on-success-rejected-and-prior-config-kept."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-event-invoke-config-s3-on-success-rejected-and-prior-config-kept"
GROUP = "event-invoke-config"
SERVICES = ["lambda"]

_CODE = "def handler(event, context):\n    return {'ok': True}\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """``(code, HTTP status, message)`` of the error ``call`` raises; a success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"],
                exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message", ""))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _CODE)
    return buf.getvalue()


def _bucket(ctx, s3) -> str:
    """An empty bucket of the check's own, tagged, deleted at the end."""
    name = ctx.unique_name("sim2real-eicup-")
    kw = {"Bucket": name}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, bucket: str) -> str:
    """An execution role that may write records into ``bucket`` and list it, nothing else."""
    name = ctx.unique_name("sim2real-eicup-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"}]}
    iam.put_role_policy(RoleName=name, PolicyName="record-bucket", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="record-bucket"), "NoSuchEntity"))
    return arn


def _delete_function(lam, name: str) -> None:
    """Delete the function and wait until a read misses it, so its role outlives it."""
    _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
    for _ in range(30):
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function still readable 60 s after its delete")


def _function(ctx, lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried only while the new role cannot yet be assumed by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                Handler="main.handler", Code={"ZipFile": _zip()},
                                Timeout=5, MemorySize=128, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_function(lam, name))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})


def _update_retrying_grant(lam, **kw) -> dict:
    """UpdateFunctionEventInvokeConfig, retried while the role's bucket grant propagates."""
    for attempt in range(8):
        try:
            return lam.update_function_event_invoke_config(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunctionEventInvokeConfig refuses an S3 bucket as the on-success destination and
    leaves the existing config untouched; the same bucket as on-failure merges into it.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionEventInvokeConfig.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam, s3, iam = ctx.client("lambda"), ctx.client("s3"), ctx.client("iam")
    bucket = _bucket(ctx, s3)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    role_arn = _role(ctx, iam, bucket)
    fn = ctx.unique_name("sim2real-eicup-fn-")
    _function(ctx, lam, fn, role_arn)

    lam.put_function_event_invoke_config(FunctionName=fn, MaximumRetryAttempts=1,
                                         MaximumEventAgeInSeconds=300)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    before = lam.get_function_event_invoke_config(FunctionName=fn)
    assert (before["MaximumRetryAttempts"], before["MaximumEventAgeInSeconds"]) == (1, 300), (
        f"the put read back as retries {before['MaximumRetryAttempts']!r}, "
        f"age {before['MaximumEventAgeInSeconds']!r}")

    code, status, message = _refusal(lambda: lam.update_function_event_invoke_config(
        FunctionName=fn, DestinationConfig={"OnSuccess": {"Destination": bucket_arn}}))
    got = (code, status, message.replace(bucket_arn, "<bucket-arn>"))
    want = ("InvalidParameterValueException", 400,
            "The provided destination config DestinationConfig(onSuccess=OnSuccess("
            "destination=<bucket-arn>), onFailure=null) is invalid.")
    assert got == want, f"an S3 on-success update: expected {want!r}, got {got!r}"

    kept = lam.get_function_event_invoke_config(FunctionName=fn)
    assert kept["LastModified"] == before["LastModified"], (
        f"the refused update moved LastModified from {before['LastModified']!r} "
        f"to {kept['LastModified']!r}")
    assert (kept["MaximumRetryAttempts"], kept["MaximumEventAgeInSeconds"]) == (1, 300), (
        f"the refused update changed retries to {kept['MaximumRetryAttempts']!r}, "
        f"age to {kept['MaximumEventAgeInSeconds']!r}")
    dests = kept.get("DestinationConfig", {})
    assert not dests.get("OnSuccess", {}).get("Destination"), (
        f"the refused on-success destination was stored: {dests!r}")

    _update_retrying_grant(lam, FunctionName=fn,
                           DestinationConfig={"OnFailure": {"Destination": bucket_arn}})
    merged = lam.get_function_event_invoke_config(FunctionName=fn)
    assert merged["DestinationConfig"]["OnFailure"] == {"Destination": bucket_arn}, (
        f"the S3 on-failure update read back as {merged['DestinationConfig']!r}")
    assert (merged["MaximumRetryAttempts"], merged["MaximumEventAgeInSeconds"]) == (1, 300), (
        f"a destination-only update must keep retries and age, got "
        f"{merged['MaximumRetryAttempts']!r} and {merged['MaximumEventAgeInSeconds']!r}")
    assert not merged["DestinationConfig"].get("OnSuccess", {}).get("Destination"), (
        f"an on-success destination appeared: {merged['DestinationConfig']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
