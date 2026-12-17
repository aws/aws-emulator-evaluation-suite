"""event-invoke-config-s3-on-failure-with-put-object-but-no-list-bucket-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "event-invoke-config-s3-on-failure-with-put-object-but-no-list-bucket-rejected"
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
    name = ctx.unique_name("sim2real-eicpo-")
    kw = {"Bucket": name}
    if ctx.region != "us-east-1":
        kw["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kw)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam) -> str:
    """An execution role Lambda can assume, with no permissions yet."""
    name = ctx.unique_name("sim2real-eicpo-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _grant(ctx, iam, role_arn: str, policy: str, statement: dict) -> None:
    """Attach one inline statement to the role under ``policy``."""
    name = role_arn.rsplit("/", 1)[1]
    doc = {"Version": "2012-10-17", "Statement": [statement]}
    iam.put_role_policy(RoleName=name, PolicyName=policy, PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy), "NoSuchEntity"))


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


def _put_retrying_grant(lam, **kw) -> dict:
    """PutFunctionEventInvokeConfig, retried while the role's bucket grant propagates."""
    for attempt in range(8):
        try:
            return lam.put_function_event_invoke_config(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An execution role granted s3:PutObject on the bucket but not s3:ListBucket cannot name it as
    the on-failure destination; adding s3:ListBucket makes the identical put succeed.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/invocation-async-retain-records.html
    """
    lam, s3, iam = ctx.client("lambda"), ctx.client("s3"), ctx.client("iam")
    bucket = _bucket(ctx, s3)
    bucket_arn = f"arn:aws:s3:::{bucket}"
    role_arn = _role(ctx, iam)
    _grant(ctx, iam, role_arn, "record-objects",
           {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"{bucket_arn}/*"})
    fn = ctx.unique_name("sim2real-eicpo-fn-")
    _function(ctx, lam, fn, role_arn)
    fn_arn = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function_event_invoke_config(FunctionName=fn),
                             "ResourceNotFoundException"))
    put = {"FunctionName": fn, "MaximumEventAgeInSeconds": 120,
           "DestinationConfig": {"OnFailure": {"Destination": bucket_arn}}}

    want = ("InvalidParameterValueException", 400,
            "The function execution role does not have permissions to call ListBucket on S3")
    got = _refusal(lambda: lam.put_function_event_invoke_config(**put))
    assert got == want, f"PutObject without ListBucket: expected {want!r}, got {got!r}"

    code, status, message = _refusal(lambda: lam.get_function_event_invoke_config(FunctionName=fn))
    absent = (code, status, message.replace(fn_arn, "<function-arn>"))
    none = ("ResourceNotFoundException", 404,
            "The function <function-arn>:$LATEST doesn't have an EventInvokeConfig")
    assert absent == none, f"after the refused put: expected {none!r}, got {absent!r}"

    _grant(ctx, iam, role_arn, "list-bucket",
           {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": bucket_arn})
    _put_retrying_grant(lam, **put)
    stored = lam.get_function_event_invoke_config(FunctionName=fn)
    assert stored["DestinationConfig"]["OnFailure"] == {"Destination": bucket_arn}, (
        f"the granted put read back as {stored['DestinationConfig']!r}")
    assert stored["MaximumEventAgeInSeconds"] == 120, (
        f"the granted put read back age {stored['MaximumEventAgeInSeconds']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
