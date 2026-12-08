"""rest-api-s3-put-mapped-headers-become-object-metadata."""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-s3-put-mapped-headers-become-object-metadata"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "meta"
PIXELS = b"\x89PNG\r\n\x1a\n" + bytes(range(200, 256)) * 4


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Integration request header mappings reach S3 PutObject as object attributes: a static value
    and a method header land as x-amz-meta-* metadata, a mapped Content-Type as the object's type.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/request-response-data-mappings.html
    """
    ag, s3 = ctx.client("apigateway"), ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    role_arn = _uploader_role(ctx, bucket)
    api_id = _metadata_api(ctx, ag, bucket, role_arn)
    base = ctx.api_url(api_id, STAGE)
    _host_resolves(ctx, base)

    caller = ctx.unique_name("uploader-").lower()
    status, body = _keep_trying(ctx, lambda: _upload(ctx, base, "pic.png", PIXELS, caller))
    assert (status, body) == (200, b""), f"the PUT gave {status}: {body[:300]!r}"

    head = s3.head_object(Bucket=bucket, Key="pic.png")
    assert head["Metadata"] == {"caller": caller, "via": "rest-api"}, (
        f"expected metadata from the method header and the static mapping, got {head['Metadata']!r}"
    )
    assert head["ContentType"] == "image/png", (
        f"the mapped Content-Type should be stored, got {head['ContentType']!r}"
    )
    assert head["ContentLength"] == len(PIXELS), (
        f"stored {head['ContentLength']} bytes, sent {len(PIXELS)}"
    )
    stored = s3.get_object(Bucket=bucket, Key="pic.png")["Body"].read()
    assert stored == PIXELS, f"stored bytes differ from the {len(PIXELS)} sent: {stored[:16]!r}"


def _new_bucket(ctx, s3) -> str:
    """A tagged bucket owned by this run; cleanup empties and deletes it."""
    bucket = ctx.unique_name("sim2real-xsvc-meta-").lower()[:63]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _clear_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _uploader_role(ctx, bucket: str) -> str:
    """A role for API Gateway that may only s3:PutObject into ``bucket``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-meta-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_skip_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="uploader", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_skip_missing(lambda: iam.delete_role_policy(RoleName=role,
                                                                PolicyName="uploader"),
                                 "NoSuchEntity"))
    return arn


def _metadata_api(ctx, ag, bucket: str, role_arn: str) -> str:
    """PUT /s3?key=... with three integration header mappings onto PutObject."""
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-meta-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        binaryMediaTypes=["image/png"],
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _api_gone(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="s3")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.key": True,
                           "method.request.header.X-Caller": True,
                           "method.request.header.Content-Type": True},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        credentials=role_arn,
        requestParameters={
            "integration.request.path.key": "method.request.querystring.key",
            "integration.request.header.x-amz-meta-caller": "method.request.header.X-Caller",
            "integration.request.header.x-amz-meta-via": "'rest-api'",
            "integration.request.header.Content-Type": "method.request.header.Content-Type",
        },
        passthroughBehavior="WHEN_NO_MATCH",
    )
    for code in ("200", "500"):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="PUT", statusCode=code)
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="PUT",
                                statusCode="500")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="PUT",
                                statusCode="200", selectionPattern=r"2\d{2}")
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    return api_id


def _upload(ctx, base: str, key: str, data: bytes, caller: str):
    """(status, body) of one SigV4-signed image/png PUT naming ``caller`` in X-Caller."""
    url = f"{base}/s3?{urllib.parse.urlencode({'key': key})}"
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    request = AWSRequest(method="PUT", url=url, data=data,
                         headers={"Content-Type": "image/png", "Accept": "application/json",
                                  "X-Caller": caller})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(request)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    sent = urllib.request.Request(url, data=data, method="PUT", headers=dict(request.headers))
    try:
        with urllib.request.urlopen(sent, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _keep_trying(ctx, call):
    """``call()`` until a 200, 10 times at most, while the stage host and fresh role settle."""
    sleep_s, answer = 1.0, None
    for _ in range(10):
        try:
            answer = call()
        except urllib.error.URLError as exc:
            answer = (None, str(exc.reason).encode())
        left = ctx.time_left()
        if answer[0] == 200 or (left is not None and left < sleep_s + 30):
            return answer
        time.sleep(sleep_s)
        sleep_s = min(sleep_s * 2, 10.0)
    return answer


def _api_gone(ag, api_id: str) -> None:
    """Delete the API, backing off on DeleteRestApi's account throttle for 8 tries at most."""
    sleep_s = 2.0
    for i in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or i == 7:
                raise
        time.sleep(sleep_s)
        sleep_s = min(sleep_s * 1.5, 20.0)


def _clear_bucket(s3, bucket: str) -> None:
    """Delete the bucket's objects and then the bucket; NoSuchBucket means done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _skip_missing(undo, *codes: str):
    """Run ``undo`` in cleanup; only its not-found ``codes`` are taken as already done."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _host_resolves(ctx, base: str) -> None:
    """Wait (bounded) until the new stage's host name resolves; it is published after creation."""
    host = urllib.parse.urlsplit(base).hostname
    deadline = time.monotonic() + 240
    while True:
        try:
            socket.getaddrinfo(host, 443)
            return
        except socket.gaierror as exc:
            left = ctx.time_left()
            if time.monotonic() > deadline or (left is not None and left < 90):
                raise AssertionError(f"the stage host never resolved: {exc}") from exc
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
