"""update-function-code-s3-bucket-trailing-dot-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-s3-bucket-trailing-dot-rejected"
GROUP = "code-deployment"
SERVICES = ["lambda", "s3"]

RUNTIME = "python3.13"
# The refusal message quotes the S3Bucket pattern without its anchors.
BUCKET_PATTERN = r"[0-9A-Za-z\.\-_]*(?<!\.)"
CODE_KEY = "packages/release-two.zip"


def _package(marker: str) -> bytes:
    """A zip whose handler answers with ``marker``, so the running code identifies itself."""
    source = (
        "def handler(event, context):\n"
        f"    return {{\"release\": {marker!r}}}\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the code update to be refused, but it returned {result!r}")


def _role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-ufcdot-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _create_function(lam, **kwargs) -> None:
    """CreateFunction, retried while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _settled(lam, name: str) -> dict:
    """The configuration once the function is Active and its last update has finished."""
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg["State"] == "Active" and cfg.get("LastUpdateStatus") == "Successful":
            return cfg
        assert cfg["State"] != "Failed" and cfg.get("LastUpdateStatus") != "Failed", (
            f"function {name} failed: {cfg.get('StateReason')!r} {cfg.get('LastUpdateStatusReason')!r}"
        )
        assert time.monotonic() < deadline, f"function {name} still {cfg['State']!r} after 120 s"
        time.sleep(2)


def _release(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert "FunctionError" not in resp, f"invoke of {name} failed: {body[:300]!r}"
    return json.loads(body)["release"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode refuses an S3Bucket ending in a dot, leaving the deployed code running,
    and the same object named by the bucket without the dot deploys and serves the new code.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    bucket = ctx.unique_name("sim2real-behav-ufcdot-")
    fn = ctx.unique_name("sim2real-behav-ufcdot-")

    # us-east-1 is S3's default location and refuses an explicit LocationConstraint naming it.
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=CODE_KEY, Body=_package("two"))

    role_arn = _role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(
        lam, FunctionName=fn, Runtime=RUNTIME, Role=role_arn, Handler="index.handler",
        Code={"ZipFile": _package("one")}, Timeout=10, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    before = _settled(lam, fn)
    assert _release(lam, fn) == "one", "the function does not run the code it was created with"

    dotted = f"{bucket}."
    code, msg = _refusal(lambda: lam.update_function_code(
        FunctionName=fn, S3Bucket=dotted, S3Key=CODE_KEY))
    expected = (
        f"1 validation error detected: Value '{dotted}' at 's3Bucket' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {BUCKET_PATTERN}"
    )
    assert (code, msg) == ("ValidationException", expected), (
        f"an S3Bucket ending in a dot answered {code!r} {msg!r}"
    )
    unchanged = lam.get_function_configuration(FunctionName=fn)
    assert unchanged["CodeSha256"] == before["CodeSha256"], (
        "the refused update changed the function's CodeSha256"
    )
    assert unchanged["RevisionId"] == before["RevisionId"], (
        "the refused update advanced the function's RevisionId"
    )
    assert _release(lam, fn) == "one", "after the refused update the function no longer runs release one"

    lam.update_function_code(FunctionName=fn, S3Bucket=bucket, S3Key=CODE_KEY)
    after = _settled(lam, fn)
    assert after["CodeSha256"] != before["CodeSha256"], (
        "an update from the undotted bucket left CodeSha256 unchanged"
    )
    assert _release(lam, fn) == "two", "the code deployed from the bucket is not the code that runs"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
