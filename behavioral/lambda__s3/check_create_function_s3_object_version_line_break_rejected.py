"""create-function-s3-object-version-line-break-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-s3-object-version-line-break-rejected"
GROUP = "deployment-packages"
SERVICES = ["lambda", "s3"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def _package(build: str) -> bytes:
    src = f"def handler(event, context):\n    return {{'build': {build!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("entry.py", src)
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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [
            {"Key": v["Key"], "VersionId": v["VersionId"]}
            for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
        ]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 120.0) -> None:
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _create(lam, **kwargs):
    # A new role takes a few seconds to become assumable by Lambda; nothing reports when.
    delay = 2.0
    for attempt in range(8):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            not_yet = exc.response["Error"].get("Message") == (
                "The role defined for the function cannot be assumed by Lambda."
            )
            if not not_yet or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateFunction refuses an S3ObjectVersion holding a line break and creates nothing, while
    the bare version id deploys that exact object version, not the bucket's newer one.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    role = ctx.unique_name("sim2real-objver-")
    bucket = ctx.unique_name("sim2real-objver-").lower()
    fn = ctx.unique_name("sim2real-objver-")
    key = "bundles/function.zip"

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older = s3.put_object(Bucket=bucket, Key=key, Body=_package("first"))["VersionId"]
    newer = s3.put_object(Bucket=bucket, Key=key, Body=_package("second"))["VersionId"]
    assert older and newer and older != newer, "two uploads to a versioned bucket gave one version"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    common = {
        "FunctionName": fn, "Runtime": "python3.13", "Role": role_arn,
        "Handler": "entry.handler", "Tags": {"sim2real": CHECK},
    }

    broken = f"{older}\n"
    got = _refusal(lambda: _create(
        lam, Code={"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": broken}, **common
    ))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{broken}' at 'code.s3ObjectVersion' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: .*",
    )
    assert got == want, f"a version id ending in a line break: expected {want!r}, got {got!r}"
    got = _refusal(lambda: lam.get_function(FunctionName=fn))
    want = (
        "ResourceNotFoundException",
        f"Function not found: arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}",
    )
    assert got == want, f"after the refused create the function read gave {got!r}, expected {want!r}"

    made = _create(lam, Code={"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": older}, **common)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    out = lam.invoke(FunctionName=fn, Payload=b"{}")
    assert "FunctionError" not in out, f"the deployed handler raised: {out['Payload'].read()!r}"
    body = json.loads(out["Payload"].read())
    assert body == {"build": "first"}, (
        f"deployed from the older object version, the handler answered {body!r}"
    )
    sha = lam.get_function_configuration(FunctionName=fn)["CodeSha256"]
    assert sha == made["CodeSha256"], f"CodeSha256 moved from {made['CodeSha256']!r} to {sha!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
