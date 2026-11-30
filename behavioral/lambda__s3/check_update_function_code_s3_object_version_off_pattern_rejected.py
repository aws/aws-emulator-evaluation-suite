"""update-function-code-s3-object-version-off-pattern-rejected."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-s3-object-version-off-pattern-rejected"
GROUP = "update_function_code"
SERVICES = ["lambda", "s3"]

_RUNTIME = "python3.13"
_ROLE_PENDING = "The role defined for the function cannot be assumed by Lambda."
_KEY = "bundles/handler.zip"
# A line break is the one thing a version id cannot hold: '.' in ^.*$ stops at it.
_BROKEN_VERSION = "first-line\nsecond-line"


def _bundle(answer: str) -> bytes:
    """A deterministic zip whose handler returns ``answer``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("svc.py", date_time=(2020, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, f"def handler(event, context):\n    return {answer!r}\n")
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *gone_codes):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _reap_log_group(logs, name, *, reads=3, interval_s=5.0, budget_s=120.0):
    """Delete ``name`` until several reads in a row find it absent; a late flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _empty_and_drop_bucket(s3, bucket):
    """Remove every object version and delete marker, then the bucket."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                      for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _bare_role(ctx, iam):
    """An execution role Lambda may assume, with no permissions of its own."""
    name = ctx.unique_name("sim2real-objver-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_once_role_assumable(lam, **params):
    """CreateFunction, retried with backoff only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            return lam.create_function(**params)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or err.get("Message") != _ROLE_PENDING:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 20))


def _answer(lam, fn):
    resp = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in resp, f"the invocation reported {resp.get('FunctionError')!r}"
    return json.loads(resp["Payload"].read())


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode refuses an S3ObjectVersion containing a line break and keeps the
    deployed code, while a real older version id deploys exactly that version's bytes.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-objver-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older, newer = _bundle("older-upload"), _bundle("newer-upload")
    older_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=older)["VersionId"]
    newer_version = s3.put_object(Bucket=bucket, Key=_KEY, Body=newer)["VersionId"]
    assert older_version != newer_version, "two uploads to a versioned key share one version id"

    role_arn = _bare_role(ctx, iam)
    fn = ctx.unique_name("sim2real-objver-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    inline = _bundle("inline-original")
    _create_once_role_assumable(
        lam, FunctionName=fn, Runtime=_RUNTIME, Handler="svc.handler", Role=role_arn,
        Code={"ZipFile": inline}, Timeout=5, MemorySize=128, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    got = _refusal(lambda: lam.update_function_code(
        FunctionName=fn, S3Bucket=bucket, S3Key=_KEY, S3ObjectVersion=_BROKEN_VERSION))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_BROKEN_VERSION}' at 's3ObjectVersion' failed "
            "to satisfy constraint: Member must satisfy regular expression pattern: .*")
    assert got == want, f"an S3ObjectVersion with a line break answered {got!r}, expected {want!r}"

    unchanged = lam.get_function_configuration(FunctionName=fn)
    assert unchanged["CodeSha256"] == _sha256_b64(inline), (
        "the refused update changed the deployed code hash")
    assert _answer(lam, fn) == "inline-original", "the refused update changed what the function runs"

    updated = lam.update_function_code(
        FunctionName=fn, S3Bucket=bucket, S3Key=_KEY, S3ObjectVersion=older_version)
    assert updated["CodeSha256"] == _sha256_b64(older), (
        "UpdateFunctionCode with the older version id reported a hash other than that upload's")
    lam.get_waiter("function_updated_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    served = _answer(lam, fn)
    assert served == "older-upload", (
        f"after deploying the older version id the function answered {served!r}")
    final = lam.get_function_configuration(FunctionName=fn)
    assert final["CodeSha256"] == _sha256_b64(older), "the stored code hash is not the older upload's"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
