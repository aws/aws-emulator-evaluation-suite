"""create-function-from-a-deleted-s3-object-version-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-from-a-deleted-s3-object-version-rejected"
GROUP = "code-deployment"
SERVICES = ["lambda"]


_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already gone."""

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
    """Delete ``name`` until it stays absent for ``reads`` consecutive reads; raise past the budget."""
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
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _zip(body: str) -> bytes:
    """A deployment package holding one handler module whose source is ``body``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", body)
    return buf.getvalue()


def _handler(word: str) -> bytes:
    """A package whose handler answers ``{"word": word}``."""
    return _zip(f"def handler(event, context):\n    return {{'word': {word!r}}}\n")


def _make_role(ctx, iam, *policies: str) -> str:
    """An execution role of this check's own carrying the given AWS managed policies."""
    name = ctx.unique_name("sim2real-fn-role-")[:64]
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for pol in policies:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
        ctx.on_cleanup(_teardown(
            lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return arn


def _create_fn(ctx, lam, name: str, role: str, code: dict) -> dict:
    """CreateFunction, retried only while the new role is not yet assumable by Lambda."""
    delay = 2.0
    for attempt in range(10):
        try:
            made = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler", Role=role,
                Code=code, Timeout=10, Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _settle(lam, name)
    return made


def _settle(lam, name: str, qualifier: str | None = None) -> dict:
    """Poll until the function is Active with no update in progress; raise on Failed."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    deadline = time.monotonic() + 120
    while True:
        cfg = lam.get_function_configuration(FunctionName=name, **extra)
        assert cfg.get("State") != "Failed", f"function entered Failed: {cfg.get('StateReason')!r}"
        assert cfg.get("LastUpdateStatus") != "Failed", (
            f"update failed: {cfg.get('LastUpdateStatusReason')!r}")
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus") in (None, "Successful"):
            return cfg
        assert time.monotonic() < deadline, f"function not settled: {cfg.get('State')!r}"
        time.sleep(1)


def _call(lam, name: str, qualifier: str | None = None) -> dict:
    """A synchronous invoke; asserts it ran without a function error and returns its JSON."""
    extra = {"Qualifier": qualifier} if qualifier else {}
    resp = lam.invoke(FunctionName=name, Payload=b"{}", **extra)
    body = resp["Payload"].read()
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoke of {qualifier or '$LATEST'} returned {resp['StatusCode']!r}: {body[:300]!r}")
    return json.loads(body)


def _error(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _versioned_bucket(ctx, s3) -> str:
    """A versioned bucket of this check's own; teardown removes every version, then the bucket."""
    bucket = ctx.unique_name("sim2real-fncode-")[:63].lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)

    def empty_and_delete() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    return bucket


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data", "plane:control", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """CreateFunction naming an S3ObjectVersion that was permanently deleted is refused and creates
    no function, while a live older version deploys that version's code and an update naming no
    version deploys the key's current object.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    s3 = ctx.client("s3")
    good = ctx.unique_name("sim2real-s3ver-ok-")[:64]
    bad = ctx.unique_name("sim2real-s3ver-gone-")[:64]
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good}"))
    bucket = _versioned_bucket(ctx, s3)
    key = "package.zip"
    v_old = s3.put_object(Bucket=bucket, Key=key, Body=_handler("older"))["VersionId"]
    v_cur = s3.put_object(Bucket=bucket, Key=key, Body=_handler("current"))["VersionId"]
    v_gone = s3.put_object(Bucket=bucket, Key=key, Body=_handler("removed"))["VersionId"]
    s3.delete_object(Bucket=bucket, Key=key, VersionId=v_gone)
    assert len({v_old, v_cur, v_gone}) == 3, "three PutObjects to a versioned bucket shared a VersionId"
    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["VersionId"] == v_cur, "deleting the newest version did not make the prior one current"

    role = _make_role(ctx, iam, _BASIC)
    good_arn = _create_fn(ctx, lam, good, role, {"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": v_old})["FunctionArn"]
    assert _call(lam, good) == {"word": "older"}, "the pinned older object version did not deploy"

    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=bad),
                             "ResourceNotFoundException"))
    got = _error(lambda: lam.create_function(
        FunctionName=bad, Runtime="python3.13", Handler="app.handler", Role=role, Timeout=10,
        Code={"S3Bucket": bucket, "S3Key": key, "S3ObjectVersion": v_gone}, Tags={"sim2real": CHECK}))
    assert got == ("InvalidParameterValueException", (
        "Error occurred while GetObjectVersion. S3 Error Code: NoSuchVersion. "
        "S3 Error Message: The specified version does not exist.")), (
        f"CreateFunction from a deleted object version answered {got!r}")
    absent = _error(lambda: lam.get_function(FunctionName=bad))
    bad_arn = f"{good_arn.rsplit(':', 1)[0]}:{bad}"
    assert absent == ("ResourceNotFoundException", f"Function not found: {bad_arn}"), (
        f"GetFunction after the refused create answered {absent!r}")

    lam.update_function_code(FunctionName=good, S3Bucket=bucket, S3Key=key)
    _settle(lam, good)
    assert _call(lam, good) == {"word": "current"}, (
        "an update naming no S3ObjectVersion did not deploy the key's current object")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
