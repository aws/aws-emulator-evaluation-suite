"""update-function-code-deleted-s3-object-version-rejected-keeps-running-code."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-function-code-deleted-s3-object-version-rejected-keeps-running-code"
GROUP = "compute"
SERVICES = ["lambda"]

_OBJECT = "deploy/fn.zip"
_NO_VERSION = (
    "Error occurred while GetObjectVersion. S3 Error Code: NoSuchVersion. "
    "S3 Error Message: The specified version does not exist."
)

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _guarded(fn, *gone_codes: str):
    """Teardown wrapper: only ``gone_codes`` count as already deleted, anything else raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _archive(release: str) -> bytes:
    """A one-file package whose handler names its ``release``; fixed timestamp, stable bytes."""
    src = f"def main(event, context):\n    return {{'release': {release!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("fn.py", date_time=(2021, 6, 1, 12, 0, 0))
        info.external_attr = 0o644 << 16
        zf.writestr(info, src)
    return buf.getvalue()


def _digest(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; returning normally fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _purge_bucket(s3, bucket: str) -> None:
    """Remove every version and delete marker in ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _clear_logs(logs, group: str, budget_s: float = 20.0) -> None:
    """Delete ``group`` repeatedly until three consecutive reads see it gone."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < 3:
        names = [g["logGroupName"] for g in
                 logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
        if group in names:
            quiet = 0
            _guarded(lambda: logs.delete_log_group(logGroupName=group),
                     "ResourceNotFoundException")()
        else:
            quiet += 1
        if quiet < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"{group!r} still recreated after {budget_s}s")
            time.sleep(2)


def _create_when_role_ready(lam, **kwargs) -> dict:
    """CreateFunction, retried with backoff only while Lambda cannot yet assume the new role."""
    wait = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException" or attempt == 9
                    or "cannot be assumed" not in err.get("Message", "")):
                raise
            time.sleep(wait)
            wait = min(wait * 2, 8.0)
    raise AssertionError("unreachable")


def _settled(lam, name: str) -> dict:
    """Poll until the function is Active with no update in flight; raise on failure or timeout."""
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus", "Successful") == "Successful":
            return conf
        if "Failed" in (conf["State"], conf.get("LastUpdateStatus")) or time.monotonic() > deadline:
            raise AssertionError(
                f"function did not settle: {conf['State']!r}/{conf.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _release(lam, name: str) -> str:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    out = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the function raised: {out!r}"
    return out["release"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateFunctionCode naming a deleted S3ObjectVersion is refused with NoSuchVersion and leaves
    the deployed code and its invocations untouched; naming a live version then deploys it.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_UpdateFunctionCode.html
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-ucver-")
    role = ctx.unique_name("sim2real-ucver-role-")
    fn = ctx.unique_name("sim2real-ucver-fn-")

    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    first, second, dropped = _archive("first"), _archive("second"), _archive("dropped")
    first_vid = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=first)["VersionId"]
    second_vid = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=second)["VersionId"]
    dropped_vid = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=dropped)["VersionId"]
    assert len({first_vid, second_vid, dropped_vid}) == 3, "three writes must mint three VersionIds"
    s3.delete_object(Bucket=bucket, Key=_OBJECT, VersionId=dropped_vid)

    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _clear_logs(logs, f"/aws/lambda/{fn}"))
    _create_when_role_ready(
        lam, FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="fn.main", Timeout=10,
        Code={"S3Bucket": bucket, "S3Key": _OBJECT, "S3ObjectVersion": first_vid},
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_guarded(lambda: lam.delete_function(FunctionName=fn),
                            "ResourceNotFoundException"))
    before = _settled(lam, fn)
    assert before["CodeSha256"] == _digest(first), "the function must start on the first version"
    assert _release(lam, fn) == "first", "the function must first run the first version's code"

    got = _refused(lambda: lam.update_function_code(
        FunctionName=fn, S3Bucket=bucket, S3Key=_OBJECT, S3ObjectVersion=dropped_vid))
    assert got == ("InvalidParameterValueException", _NO_VERSION), (
        f"UpdateFunctionCode with a deleted S3ObjectVersion answered {got!r}"
    )

    after = _settled(lam, fn)
    assert after["CodeSha256"] == before["CodeSha256"], (
        "a refused UpdateFunctionCode must leave CodeSha256 unchanged"
    )
    assert after["RevisionId"] == before["RevisionId"], (
        "a refused UpdateFunctionCode must not advance the function's RevisionId"
    )
    assert _release(lam, fn) == "first", "after the refusal the function must still run 'first'"

    moved = lam.update_function_code(
        FunctionName=fn, S3Bucket=bucket, S3Key=_OBJECT, S3ObjectVersion=second_vid)
    assert moved["CodeSha256"] == _digest(second), (
        "naming a live S3ObjectVersion must store that version's bytes"
    )
    _settled(lam, fn)
    assert _release(lam, fn) == "second", "after the accepted update the function must run 'second'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
