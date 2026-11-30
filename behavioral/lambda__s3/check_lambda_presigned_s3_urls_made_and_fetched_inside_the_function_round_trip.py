"""lambda-presigned-s3-urls-made-and-fetched-inside-the-function-round-trip."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-presigned-s3-urls-made-and-fetched-inside-the-function-round-trip"
GROUP = "in-function-sdk"
SERVICES = ["lambda", "s3"]

_TAGS = {"sim2real": CHECK}

# The function presigns with its runtime SDK and dials the URLs with urllib, as a browser would.
# Path style keeps the presigned host regional; a new bucket's global name can lag its region.
_HANDLER = r"""
import urllib.error
import urllib.request

import boto3
from botocore.config import Config


def _fetch(url, method='GET', data=None):
    req = urllib.request.Request(url, data=data, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def handler(event, context):
    s3 = boto3.client('s3', config=Config(
        signature_version='s3v4', s3={'addressing_style': 'path'}))
    get_url = s3.generate_presigned_url(
        'get_object', Params={'Bucket': event['bucket'], 'Key': event['get_key']}, ExpiresIn=300)
    put_url = s3.generate_presigned_url(
        'put_object', Params={'Bucket': event['bucket'], 'Key': event['put_key']}, ExpiresIn=300)
    got = _fetch(get_url)
    put = _fetch(put_url, 'PUT', event['put_body'].encode())
    if got[0] == 403 or put[0] == 403:
        return {'propagating': True, 'get': got, 'put': put}
    return {'get': got, 'put': put}
"""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Presigned GET and PUT URLs a function makes with its runtime SDK, and dials itself over
    plain HTTPS, read the runner's object and write one the runner reads back.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    bucket = _bucket(ctx, s3, "sim2real-presignfn-")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    _, role_arn = _role(ctx, iam, "sim2real-presignfn-role-", [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
         "Resource": f"arn:{partition}:s3:::{bucket}/*"}])
    fn = _function(ctx, lam, "sim2real-presignfn-fn-", role_arn, "python3.13", "index.handler",
                   _zip({"index.py": _HANDLER}))

    runner_body = ctx.unique_name("from-runner-")
    s3.put_object(Bucket=bucket, Key="runner.txt", Body=runner_body.encode())
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="runner.txt"), "NoSuchKey"))
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="function.txt"),
                             "NoSuchKey"))
    fn_body = ctx.unique_name("from-function-")
    got = _invoke(ctx, lam, fn, {"bucket": bucket, "get_key": "runner.txt",
                                 "put_key": "function.txt", "put_body": fn_body})
    assert got["get"] == [200, runner_body], (
        f"the presigned GET answered {got['get']!r}, expected 200 with {runner_body!r}"
    )
    assert got["put"][0] == 200, f"the presigned PUT answered {got['put']!r}"
    written = s3.get_object(Bucket=bucket, Key="function.txt")["Body"].read().decode()
    assert written == fn_body, f"the presigned PUT stored {written!r}, expected {fn_body!r}"


def _bucket(ctx, s3, prefix: str) -> str:
    name = ctx.unique_name(prefix).lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [
        {"Key": k, "Value": v} for k, v in _TAGS.items()]})
    return name


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of *not_found*."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _role(ctx, iam, prefix: str, statements: list[dict]) -> tuple[str, str]:
    """A Lambda execution role holding only *statements*; no log writes, so no log group is left."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
    return buf.getvalue()


def _function(ctx, lam, prefix: str, role_arn: str, runtime: str, handler: str, code: bytes,
              **extra) -> str:
    """Create a function, retrying while its new role propagates, and wait until it is Active."""
    name = ctx.unique_name(prefix)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512, Tags=_TAGS, **extra,
            )
            break
        except ClientError as exc:
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                           and "assumed" in str(exc))
            if not propagating or time.monotonic() > deadline:
                if propagating and _budget_spent(ctx):
                    raise TimeoutError("run budget ended while the role propagated") from exc
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    timeout = _budget_s(ctx, 150.0)
    deadline = time.monotonic() + timeout
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return name
        assert conf["State"] == "Pending", f"function {name} became {conf['State']!r}: {conf!r}"
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name} was Pending")
            raise AssertionError(f"function {name} still Pending after {timeout:.0f}s")
        time.sleep(2.0)


def _invoke(ctx, lam, name: str, event: dict) -> dict:
    """Invoke and decode; a handler error fails the check with the runtime's error payload.

    Retries while a just-granted permission is still denied inside the function.
    """
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        response = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
        payload = json.loads(response["Payload"].read() or b"null")
        assert "FunctionError" not in response, (
            f"{name} raised {response['FunctionError']!r}: {payload!r}"
        )
        if not (isinstance(payload, dict) and payload.get("propagating")):
            return payload
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name}'s role was denied")
            raise AssertionError(f"{name}'s role was still denied: {payload!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
