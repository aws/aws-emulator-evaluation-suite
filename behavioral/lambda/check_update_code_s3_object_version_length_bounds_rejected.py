"""update-code-s3-object-version-length-bounds-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-code-s3-object-version-length-bounds-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_KEY = "bundles/next.zip"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused but was accepted: {got!r}")


def _bundle(release: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("svc.py", f"def handler(event, context):\n    return {{'release': {release!r}}}\n")
    return buf.getvalue()


def _empty_bucket(s3, bucket: str) -> None:
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise
    _teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")()


def _create_function(ctx, lam, **kwargs) -> None:
    """CreateFunction, retried while the just-created role is not yet assumable; bounded."""
    delay = 2.0
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            settling = (err["Code"] == "InvalidParameterValueException"
                        and "cannot be assumed" in err.get("Message", ""))
            if not settling or attempt == 9 or ctx.time_left() < 30:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 12.0)


def _release(lam, fn: str) -> str:
    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    return json.loads(out["Payload"].read())["release"]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode refuses an empty or 1025-character S3ObjectVersion and lets a
    1024-character one through to the object lookup, leaving the running code unchanged until a
    real version id deploys it.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionCode.html
    """
    lam = ctx.client("lambda")
    unchecked = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-objver-").lower()[:63]
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    version_id = s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle("next"))["VersionId"]

    role_name = ctx.unique_name("sim2real-behav-objrole-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-behav-objfn-")
    _create_function(ctx, lam, FunctionName=fn, Runtime="python3.13", Role=role_arn,
                     Handler="svc.handler", Code={"ZipFile": _bundle("first")},
                     Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    sha_before = lam.get_function_configuration(FunctionName=fn)["CodeSha256"]
    assert _release(lam, fn) == "first", "the new function did not run its first bundle"

    def update(version: str):
        return unchecked.update_function_code(
            FunctionName=fn, S3Bucket=bucket, S3Key=_KEY, S3ObjectVersion=version)

    got = _refused(lambda: update(""))
    want = ("ValidationException",
            "1 validation error detected: Value '' at 's3ObjectVersion' failed to satisfy "
            "constraint: Member must have length greater than or equal to 1")
    assert got == want, f"an empty S3ObjectVersion was answered {got!r}, expected {want!r}"

    over = "7" * 1025
    got = _refused(lambda: update(over))
    want = ("ValidationException",
            f"1 validation error detected: Value '{over}' at 's3ObjectVersion' failed to satisfy "
            "constraint: Member must have length less than or equal to 1024")
    assert got == want, f"a 1025-character S3ObjectVersion was answered {got!r:.300}"

    at_limit = "7" * 1024
    got = _refused(lambda: update(at_limit))
    want = ("InvalidParameterValueException",
            "Error occurred while GetObjectVersion. S3 Error Code: InvalidArgument. "
            "S3 Error Message: Invalid version id specified")
    assert got == want, f"a 1024-character S3ObjectVersion was answered {got!r}, expected {want!r}"

    sha_after = lam.get_function_configuration(FunctionName=fn)["CodeSha256"]
    assert sha_after == sha_before, "a refused UpdateFunctionCode changed the code hash"
    assert _release(lam, fn) == "first", "a refused UpdateFunctionCode changed the running code"

    lam.update_function_code(FunctionName=fn, S3Bucket=bucket, S3Key=_KEY,
                             S3ObjectVersion=version_id)
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    assert lam.get_function_configuration(FunctionName=fn)["CodeSha256"] != sha_before, (
        "deploying the object's real version left the code hash unchanged")
    assert _release(lam, fn) == "next", "the function does not run the bundle at the real version"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
