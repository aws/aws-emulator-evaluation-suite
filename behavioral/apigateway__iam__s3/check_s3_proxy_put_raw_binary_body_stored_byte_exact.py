"""s3-proxy-put-raw-binary-body-stored-byte-exact."""
from __future__ import annotations

import base64
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-proxy-put-raw-binary-body-stored-byte-exact"
GROUP = "s3-proxy-binary"
SERVICES = ["apigateway", "iam", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    _teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName=policy), "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account, so a throttle is retried with backoff, then raised."""
    delay = 2.0
    for attempt in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _signed(ctx, method: str, url: str, body: bytes, headers: dict):
    """Send a SigV4 (execute-api) request; return (status, body)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    creds = Credentials(env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY"),
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method=method, url=url, data=body, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    out = urllib.request.Request(url, data=body or None, method=method, headers=dict(req.headers))
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _await_dns(url: str, budget_s: float = 240.0) -> None:
    """Wait until a new stage's host resolves; its DNS name appears after CreateRestApi."""
    host = urllib.parse.urlsplit(url).hostname
    deadline = time.monotonic() + budget_s
    while True:
        try:
            socket.getaddrinfo(host, 443)
            return
        except socket.gaierror:
            if time.monotonic() > deadline:
                raise AssertionError(f"the stage host never resolved within {budget_s}s")
        time.sleep(2.0)


def _until_200(send, attempts: int = 10):
    """Repeat ``send`` while the integration role is not yet usable; return the 200 answer."""
    delay = 1.0
    status, body = send()
    for _ in range(attempts - 1):
        if status == 200:
            break
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
        status, body = send()
    assert status == 200, f"the request never reached 200; last status {status!r} body {body[:300]!r}"
    return body


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A raw binary PUT to an S3 proxy method (binary media type, CONVERT_TO_BINARY) answers 200
    with an empty payload and S3 stores the bytes unchanged, while the same bytes sent base64-encoded
    as text/plain, outside binaryMediaTypes, are decoded back to them before S3 stores them.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-content-encodings-examples-image-s3.html
    """
    apigw, iam, s3 = ctx.client("apigateway"), ctx.client("iam"), ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-blob-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    role = ctx.unique_name("sim2real-xsvc-blobput-")
    policy_name = "put-objects"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*"}]}))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-blobapi-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        binaryMediaTypes=["application/octet-stream", "image/jpeg"],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="s3")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="PUT",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.querystring.key": False})
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        credentials=role_arn,
        requestParameters={"integration.request.path.key": "method.request.querystring.key"},
        passthroughBehavior="WHEN_NO_MATCH",
        contentHandling="CONVERT_TO_BINARY",
    )
    for code, pattern in (("200", "2\\d{2}"), ("500", None)):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="PUT",
                                  statusCode=code)
        extra = {"selectionPattern": pattern} if pattern else {}
        apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="PUT",
                                       statusCode=code, **extra)
    apigw.create_deployment(restApiId=api_id, stageName="v1")

    # Every byte value, so a target that treats the body as UTF-8 text alters it.
    payload = bytes(range(256)) * 4
    key = "upload-blob.bin"
    url = f"{ctx.api_url(api_id, 'v1')}/s3?key={key}"
    _await_dns(url)
    body = _until_200(lambda: _signed(ctx, "PUT", url, payload, {
        "Content-Type": "application/octet-stream", "Accept": "application/json"}))
    assert body == b"", f"expected the PUT's 200 to carry an empty payload, got {body[:200]!r}"

    obj = s3.get_object(Bucket=bucket, Key=key)
    stored = obj["Body"].read()
    assert obj["ContentLength"] == len(payload), (
        f"expected a {len(payload)}-byte object, S3 reports {obj['ContentLength']!r}")
    assert stored == payload, (
        f"stored bytes differ from the request body: first 32 stored {stored[:32]!r}")

    # Control: text/plain is outside binaryMediaTypes, so CONVERT_TO_BINARY base64-decodes it.
    text_key = "upload-text.bin"
    text_url = f"{ctx.api_url(api_id, 'v1')}/s3?key={text_key}"
    encoded = base64.b64encode(payload)
    body = _until_200(lambda: _signed(ctx, "PUT", text_url, encoded, {
        "Content-Type": "text/plain", "Accept": "application/json"}))
    assert body == b"", f"expected the text PUT's 200 to carry an empty payload, got {body[:200]!r}"
    decoded = s3.get_object(Bucket=bucket, Key=text_key)["Body"].read()
    assert decoded == payload, (
        f"a text/plain body should be base64-decoded before S3 stores it: stored {len(decoded)} "
        f"bytes, first 32 {decoded[:32]!r}, expected the {len(payload)} decoded bytes")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
