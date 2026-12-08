"""create-function-from-versioned-s3-object-runs-latest-or-named-version."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-from-versioned-s3-object-runs-latest-or-named-version"
GROUP = "code-deployment"
SERVICES = ["lambda"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_KEY = "bundle/handler.zip"
# A version id no object in the check's new bucket was ever given.
_NEVER_A_VERSION = "3HL4kqtJlcpXroDTDmjVBH40Nrjfkd"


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


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _package(label: str) -> bytes:
    src = f"def handler(event, context):\n    return {{'package': {label!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", src)
    return buf.getvalue()


def _sha256_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _error(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _create(lam, name: str, role_arn: str, code: dict) -> dict:
    """CreateFunction, retrying only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code=code, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or not (err["Code"] == "InvalidParameterValueException"
                                    and "cannot be assumed by Lambda" in err.get("Message", "")):
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    raise AssertionError("create_function never returned")


def _active(lam, name: str) -> dict:
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") == "Active":
            return cfg
        assert cfg.get("State") != "Failed", f"function failed: {cfg.get('StateReason')!r}"
        assert time.monotonic() < deadline, f"function still {cfg.get('State')!r} after 120 s"
        time.sleep(2)


def _ran(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke returned {resp['StatusCode']!r} {resp.get('FunctionError')!r}: {body[:200]!r}"
    )
    return json.loads(body)["package"]


def _function_names(lam) -> set:
    names: set = set()
    for page in lam.get_paginator("list_functions").paginate():
        names.update(f["FunctionName"] for f in page["Functions"])
    return names


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:control", "plane:data", "dp:api",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """From a versioned S3 object, CreateFunction without S3ObjectVersion deploys the current
    version and with one deploys that version, each running its own code; a version id S3 does not
    hold for the object is refused and creates no function.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cf-s3ver-").lower()
    role_name = ctx.unique_name("sim2real-cf-s3ver-role-")
    current_fn = ctx.unique_name("sim2real-cf-s3ver-cur-")
    pinned_fn = ctx.unique_name("sim2real-cf-s3ver-pin-")
    refused_fn = ctx.unique_name("sim2real-cf-s3ver-bad-")

    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    older, newer = _package("older"), _package("newer")
    older_id = s3.put_object(Bucket=bucket, Key=_KEY, Body=older)["VersionId"]
    newer_id = s3.put_object(Bucket=bucket, Key=_KEY, Body=newer)["VersionId"]
    assert older_id != newer_id, "two puts to a versioned bucket returned one version id"

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=policy_arn), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{current_fn}"))
    _create(lam, current_fn, role_arn, {"S3Bucket": bucket, "S3Key": _KEY})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=current_fn),
                             "ResourceNotFoundException"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{pinned_fn}"))
    _create(lam, pinned_fn, role_arn,
            {"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectVersion": older_id})
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=pinned_fn),
                             "ResourceNotFoundException"))

    current_cfg = _active(lam, current_fn)
    assert current_cfg["CodeSha256"] == _sha256_b64(newer), (
        "with no S3ObjectVersion the function's CodeSha256 is not the current version's sha256"
    )
    pinned_cfg = _active(lam, pinned_fn)
    assert pinned_cfg["CodeSha256"] == _sha256_b64(older), (
        "with S3ObjectVersion naming the older version, CodeSha256 is not that version's sha256"
    )
    assert _ran(lam, current_fn) == "newer", "the unpinned function did not run the current code"
    assert _ran(lam, pinned_fn) == "older", "the pinned function did not run the older code"

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{refused_fn}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=refused_fn),
                             "ResourceNotFoundException"))
    got = _error(lambda: _create(
        lam, refused_fn, role_arn,
        {"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectVersion": _NEVER_A_VERSION}))
    assert got == ("InvalidParameterValueException", (
        "Error occurred while GetObjectVersion. S3 Error Code: InvalidArgument. "
        "S3 Error Message: Invalid version id specified"
    )), (
        f"CreateFunction naming a version the object never had answered {got!r}"
    )
    assert refused_fn not in _function_names(lam), "the refused CreateFunction left a function"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
