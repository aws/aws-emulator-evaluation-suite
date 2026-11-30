"""function-urlopen-put-with-altered-presigned-signature-rejected."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "function-urlopen-put-with-altered-presigned-signature-rejected"
GROUP = "data-plane"
SERVICES = ["lambda", "s3"]

_RUNTIME = "python3.13"
_BASIC_EXEC = "arn:{partition}:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

# The function presigns with the runtime's own SDK and credentials, then uploads with the stdlib.
_HANDLER = """\
import base64
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

import boto3
from botocore.config import Config


def _altered(url):
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    out = []
    for name, value in query:
        if name == "X-Amz-Signature":
            value = value[:-1] + ("1" if value[-1] == "0" else "0")
        out.append((name, value))
    return urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(out)))


def handler(event, context):
    s3 = boto3.client("s3", config=Config(signature_version="s3v4",
                                          s3={"addressing_style": "virtual"}))
    url = s3.generate_presigned_url(
        "put_object", Params={"Bucket": event["bucket"], "Key": event["key"]}, ExpiresIn=300)
    if event["alter"]:
        url = _altered(url)
    req = urllib.request.Request(url, data=base64.b64decode(event["body_b64"]), method="PUT")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return {"status": resp.status}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            root = ET.fromstring(raw)
            return {"status": exc.code, "code": root.findtext("Code"),
                    "message": root.findtext("Message")}
        except ET.ParseError:
            return {"status": exc.code, "reply": repr(raw[:300])}
    except Exception as exc:
        return {"error": type(exc).__name__, "message": str(exc)}
"""

_MISMATCH = ("The request signature we calculated does not match the signature you provided. "
             "Check your key and signing method.")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A python3.13 function's urlopen PUT to its presigned S3 URL with one signature digit changed
    is refused 403 SignatureDoesNotMatch and stores nothing; the unaltered URL then stores the body.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/PresignedUrlUploadObject.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "uploads/altered.bin"
    body = b"payload-" + ctx.unique_name("b-").encode()
    role_arn = _execution_role(ctx, lambda partition: [{
        "Effect": "Allow", "Action": "s3:PutObject",
        "Resource": f"arn:{partition}:s3:::{bucket}/uploads/*"}])
    fn = _function(ctx, role_arn)
    event = {"bucket": bucket, "key": key, "body_b64": base64.b64encode(body).decode()}

    # The intact URL is the control, so it runs last: a 403 there is IAM lag, retried.
    refused = _invoke_with_iam_retry(ctx, fn, dict(event, alter=True), retry_on_403=False)
    assert "error" not in refused, f"urllib.request.urlopen PUT failed in the function: {refused!r}"
    want = {"status": 403, "code": "SignatureDoesNotMatch", "message": _MISMATCH}
    assert refused == want, f"the altered presigned PUT answered {refused!r}, expected {want!r}"
    assert _error_code(lambda: s3.head_object(Bucket=bucket, Key=key)) == "404", (
        "the refused PUT left an object behind")

    ok = _invoke_with_iam_retry(ctx, fn, dict(event, alter=False), retry_on_403=True)
    assert ok == {"status": 200}, f"the unaltered presigned PUT answered {ok!r}, expected 200"
    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == body, f"the object holds {stored!r}, expected {body!r}"


def _error_code(fn) -> str:
    """The error code ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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
    name = ctx.unique_name("sim2real-xsvc-putbad-role-")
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
    name = ctx.unique_name("sim2real-xsvc-putbad-fn-")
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


def _invoke_with_iam_retry(ctx, fn: str, event: dict, *, retry_on_403: bool) -> dict:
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
        if not retry_on_403 or out.get("status") != 403:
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
    name = ctx.unique_name("sim2real-xsvc-putbad-")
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
