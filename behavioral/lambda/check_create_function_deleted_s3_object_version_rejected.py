"""create-function-deleted-s3-object-version-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-deleted-s3-object-version-rejected"
GROUP = "compute"
SERVICES = ["lambda"]

_KEY = "bundle/handler.zip"
_MISSING_VERSION = (
    "Error occurred while GetObjectVersion. S3 Error Code: NoSuchVersion. "
    "S3 Error Message: The specified version does not exist."
)

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _undo(fn, *gone_codes: str):
    """A cleanup that calls ``fn`` and treats only the named not-found codes as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _bundle(label: str) -> bytes:
    """A handler returning ``label``, zipped with a fixed timestamp for reproducible bytes."""
    src = f"def handler(event, context):\n    return {{'build': {label!r}}}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        entry = zipfile.ZipInfo("handler.py", date_time=(2020, 1, 1, 0, 0, 0))
        entry.external_attr = 0o644 << 16
        zf.writestr(entry, src)
    return buf.getvalue()


def _sha(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _empty_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket itself."""
    try:
        pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pages:
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_log_group(logs, name: str, budget_s: float = 20.0) -> None:
    """Remove the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            _undo(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _make_function(lam, **kwargs) -> dict:
    """CreateFunction, repeated only while the new execution role is still propagating."""
    pause = 1.0
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"] != "InvalidParameterValueException" or attempt == 9
                    or "cannot be assumed" not in err.get("Message", "")):
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _active(lam, name: str) -> None:
    deadline = time.monotonic() + 120
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active" and conf.get("LastUpdateStatus") in (None, "Successful"):
            return
        if conf["State"] == "Failed" or time.monotonic() > deadline:
            raise AssertionError(f"function never became Active: {conf['State']!r}")
        time.sleep(2)


def _run(lam, name: str) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=b"{}")
    body = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"invoking the function raised: {body!r}"
    return body


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateFunction naming an S3ObjectVersion that was permanently deleted is refused with S3's
    NoSuchVersion and creates no function; the same request naming a live version succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_FunctionCode.html
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-cfver-")
    role_name = ctx.unique_name("sim2real-cfver-role-")
    control_fn = ctx.unique_name("sim2real-cfver-ctl-")
    subject_fn = ctx.unique_name("sim2real-cfver-sub-")

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    kept, gone = _bundle("kept"), _bundle("removed")
    kept_vid = s3.put_object(Bucket=bucket, Key=_KEY, Body=kept)["VersionId"]
    gone_vid = s3.put_object(Bucket=bucket, Key=_KEY, Body=gone)["VersionId"]
    assert kept_vid != gone_vid, "two writes to a versioned key must produce distinct VersionIds"
    s3.delete_object(Bucket=bucket, Key=_KEY, VersionId=gone_vid)

    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    def request(name: str, version: str) -> dict:
        return {
            "FunctionName": name, "Runtime": "python3.13", "Role": role_arn,
            "Handler": "handler.handler", "Timeout": 10, "Tags": {"sim2real": CHECK},
            "Code": {"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectVersion": version},
        }

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{control_fn}"))
    made = _make_function(lam, **request(control_fn, kept_vid))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=control_fn),
                         "ResourceNotFoundException"))
    assert made["CodeSha256"] == _sha(kept), "the control function must store the live version's bytes"
    _active(lam, control_fn)
    assert _run(lam, control_fn) == {"build": "kept"}, "the control function ran unexpected code"

    ctx.on_cleanup(lambda: _drop_log_group(logs, f"/aws/lambda/{subject_fn}"))
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=subject_fn),
                         "ResourceNotFoundException"))
    got = _refusal(lambda: lam.create_function(**request(subject_fn, gone_vid)))
    assert got == ("InvalidParameterValueException", _MISSING_VERSION), (
        f"CreateFunction with a deleted S3ObjectVersion answered {got!r}"
    )

    code, message = _refusal(lambda: lam.get_function(FunctionName=subject_fn))
    assert code == "ResourceNotFoundException", (
        f"after the refused create GetFunction answered {code!r}; no function may exist"
    )
    assert message.startswith("Function not found: arn:") and message.endswith(
        f":function:{subject_fn}"
    ), f"GetFunction's not-found message does not name the requested function: {message!r}"

    again = lam.create_function(**request(subject_fn, kept_vid))
    assert again["CodeSha256"] == _sha(kept), (
        "the same CreateFunction naming the live version must store that version's bytes"
    )
    _active(lam, subject_fn)
    assert _run(lam, subject_fn) == {"build": "kept"}, "the recreated function ran unexpected code"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
