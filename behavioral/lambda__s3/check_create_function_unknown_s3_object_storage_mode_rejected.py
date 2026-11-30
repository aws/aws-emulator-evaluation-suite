"""create-function-unknown-s3-object-storage-mode-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-function-unknown-s3-object-storage-mode-rejected"
GROUP = "deployment-package-storage-mode"
SERVICES = ["lambda", "s3"]

_KEY = "pkg/fn.zip"
_ROLE_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _bundle() -> bytes:
    """A deployment package whose ``serve`` returns the length of the event's ``text``."""
    src = "def serve(event, context):\n    return {'n': len(event['text'])}\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fn.py", src)
    return buf.getvalue()


def _rejection(fn):
    """``(code, message)`` of the call's ClientError; a call that succeeds raises."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted although a refusal was expected: {value!r}")


def _safe_delete(fn, *gone_codes):
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _empty_and_drop(s3, bucket):
    """Remove every object, then the bucket itself."""
    def go():
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return go


def _create_when_role_ready(lam, **kwargs):
    for attempt in range(10):
        try:
            return lam.create_function(**kwargs)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the new role never became assumable by Lambda")


def _reap_log_group(logs, group, reads=3, pause_s=5.0, budget_s=120.0):
    """Delete ``group`` until it stays absent for several reads; raise if it keeps returning."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < reads:
        present = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in present):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"{group!r} was still being recreated after {budget_s}s")
            time.sleep(pause_s)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """CreateFunction from an S3 package refuses an S3ObjectStorageMode outside COPY and REFERENCE
    and creates nothing; the same package with COPY deploys and runs.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    logs = ctx.client("logs")

    bucket = ctx.unique_name("sim2real-som-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_empty_and_drop(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle())

    role = ctx.unique_name("sim2real-som-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=_ROLE_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_safe_delete(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    common = {"Runtime": "python3.13", "Role": role_arn, "Handler": "fn.serve",
              "Tags": {"sim2real": CHECK}}

    bad_name = ctx.unique_name("sim2real-som-bad-")
    ctx.on_cleanup(_safe_delete(lambda: lam.delete_function(FunctionName=bad_name),
                                "ResourceNotFoundException"))
    got = _rejection(lambda: lam.create_function(
        FunctionName=bad_name,
        Code={"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectStorageMode": "MOVE"}, **common,
    ))
    want = ("ValidationException",
            "1 validation error detected: Value 'MOVE' at 'code.s3ObjectStorageMode' failed to "
            "satisfy constraint: Member must satisfy enum value set: [REFERENCE, COPY]")
    assert got == want, f"S3ObjectStorageMode 'MOVE' gave {got!r}, expected {want!r}"
    gone = _rejection(lambda: lam.get_function(FunctionName=bad_name))
    assert gone[0] == "ResourceNotFoundException", (
        f"the refused create left a function behind: GetFunction answered {gone!r}"
    )

    good_name = ctx.unique_name("sim2real-som-copy-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{good_name}"))
    _create_when_role_ready(
        lam, FunctionName=good_name,
        Code={"S3Bucket": bucket, "S3Key": _KEY, "S3ObjectStorageMode": "COPY"}, **common,
    )
    ctx.on_cleanup(_safe_delete(lambda: lam.delete_function(FunctionName=good_name),
                                "ResourceNotFoundException"))
    for _ in range(40):
        state = lam.get_function_configuration(FunctionName=good_name)["State"]
        if state == "Active":
            break
        time.sleep(1)
    else:
        raise AssertionError(f"the COPY function never became Active; last state {state!r}")

    resp = lam.invoke(FunctionName=good_name, Payload=json.dumps({"text": "storage"}).encode())
    payload = json.loads(resp["Payload"].read())
    assert "FunctionError" not in resp, f"the COPY function failed: {payload!r}"
    assert payload == {"n": 7}, f"the COPY function returned {payload!r}, expected {{'n': 7}}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
