"""function-urlopen-put-to-presigned-url-stores-the-body."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-urlopen-put-to-presigned-url-stores-the-body"
GROUP = "data-plane"
SERVICES = ["lambda", "s3"]

_RUNTIME = "python3.13"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# The function presigns with the runtime's own SDK and credentials, then uploads with the stdlib.
_HANDLER = """\
import base64
import urllib.error
import urllib.request

import boto3
from botocore.config import Config


def handler(event, context):
    s3 = boto3.client("s3", config=Config(signature_version="s3v4",
                                          s3={"addressing_style": "virtual"}))
    url = s3.generate_presigned_url(
        "put_object", Params={"Bucket": event["bucket"], "Key": event["key"]}, ExpiresIn=300)
    body = base64.b64decode(event["body_b64"])
    req = urllib.request.Request(url, data=body, method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return {"status": resp.status, "etag": resp.headers.get("ETag"),
                    "reply": resp.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as exc:
        return {"status": exc.code, "reply": exc.read().decode("utf-8", "replace")}
    except Exception as exc:
        return {"error": type(exc).__name__, "message": str(exc)}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A python3.13 function's urllib.request.urlopen PUT to an S3 URL it presigned answers 200 with
    the object's ETag, and the object then reads back with exactly the uploaded bytes.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "uploads/presigned-put.bin"
    body = bytes(range(256)) * 3 + ctx.unique_name("tail-").encode()
    role_arn = _execution_role(ctx, lambda partition: [{
        "Effect": "Allow", "Action": "s3:PutObject",
        "Resource": f"arn:{partition}:s3:::{bucket}/uploads/*"}])
    fn = _function(ctx, role_arn)

    out = _invoke_with_iam_retry(ctx, fn, {"bucket": bucket, "key": key,
                                           "body_b64": base64.b64encode(body).decode()})
    assert "error" not in out, f"urllib.request.urlopen PUT failed in the function: {out!r}"
    assert out.get("status") == 200, f"the presigned PUT answered {out!r}, expected status 200"

    got = s3.get_object(Bucket=bucket, Key=key)
    stored = got["Body"].read()
    assert stored == body, (
        f"the object holds {len(stored)} bytes that differ from the {len(body)} uploaded")
    want_etag = '"' + hashlib.md5(body).hexdigest() + '"'
    assert got["ETag"] == want_etag, f"GetObject ETag {got['ETag']!r}, expected {want_etag!r}"
    assert out.get("etag") == want_etag, (
        f"the PUT answered ETag {out.get('etag')!r}, expected {want_etag!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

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
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads")
            time.sleep(interval_s)


def _execution_role(ctx, statements) -> str:
    """A role Lambda may assume, with basic execution plus ``statements(partition)`` inline."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-putpre-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = _BASIC_EXEC.format(partition=arn.split(":")[1])
    iam.attach_role_policy(RoleName=name, PolicyArn=policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=policy),
                             "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="sim2real-inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements(arn.split(":")[1])}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="sim2real-inline"),
        "NoSuchEntity"))
    return arn


def _zip(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", code)
    return buf.getvalue()


def _function(ctx, role_arn: str) -> str:
    """The handler as a function, created through the role-propagation window and Active."""
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-putpre-fn-")
    # Registered before the create, so LIFO runs it after the function's own delete.
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime=_RUNTIME, Handler="index.handler", Role=role_arn,
                Code={"ZipFile": _zip(_HANDLER)}, Timeout=30, MemorySize=256,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A fresh role is not assumable until IAM propagates; no API reports when it is.
            if "cannot be assumed" not in str(exc) or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + 180
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf.get("State") in ("Active", "Failed"):
            break
        assert time.monotonic() < deadline, f"function stayed {conf.get('State')!r} for 180s"
        time.sleep(1)
    assert conf["State"] == "Active", (
        f"function ended {conf['State']!r}: {conf.get('StateReason')!r}")
    return name


def _invoke_with_iam_retry(ctx, fn: str, event: dict) -> dict:
    """One invoke's payload, re-invoked while the inline grant is still propagating."""
    lam = ctx.client("lambda", config=Config(read_timeout=60, retries={"max_attempts": 0}))
    out: dict = {}
    for attempt in range(8):
        resp = lam.invoke(FunctionName=fn, InvocationType="RequestResponse",
                          Payload=json.dumps(event).encode())
        raw = resp["Payload"].read()
        out = json.loads(raw) if raw else {}
        assert resp.get("FunctionError") is None, (
            f"the function raised: {resp.get('FunctionError')!r} {out!r}")
        # A 403 before the inline grant propagates is IAM lag, not the claim.
        if out.get("status") != 403:
            return out
        time.sleep(min(2 ** attempt, 10))
    return out


def _empty_and_delete(s3, name: str):
    """Delete every object of bucket ``name``, then the bucket."""

    def undo() -> None:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    return undo


def _bucket(ctx, s3) -> str:
    """A bucket of ours, tagged, emptied and deleted at cleanup."""
    name = ctx.unique_name("sim2real-xsvc-putpre-")
    # CreateBucket rejects an explicit LocationConstraint for us-east-1 alone.
    kw = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **kw)
    ctx.on_cleanup(_teardown(_empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
