"""rest-api-s3-copy-from-missing-source-rejected-through-default-500."""

from __future__ import annotations

import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-s3-copy-from-missing-source-rejected-through-default-500"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "dup"
CONTENT = b"\xfe\xedpayload to duplicate\x00" * 25


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A copy PUT through an S3 integration naming an absent x-amz-copy-source key is refused by S3
    with NoSuchKey, surfaced as the default 500, and creates no target object.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-content-encodings-examples-image-s3.html
    """
    ag, s3 = ctx.client("apigateway"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-dup-").lower()[:63]
    # The role comes first so its inline policy propagates while the rest is built.
    role_arn = _duplicator_role(ctx, bucket)
    _bucket_for_run(ctx, s3, bucket)
    s3.put_object(Bucket=bucket, Key="from/present.bin", Body=CONTENT)
    api_id = _duplicate_api(ctx, ag, bucket, role_arn)
    base = ctx.api_url(api_id, STAGE)
    _host_resolves(ctx, base)

    # Positive control: a present source copies, which also shows the role is in effect.
    present = f"{bucket}/from/present.bin"
    status, body = _settle(ctx, lambda: _dup(ctx, base, "to/control.bin", present))
    assert status == 200, f"copying a present source gave {status}: {body[:300]!r}"
    held = s3.get_object(Bucket=bucket, Key="to/control.bin")["Body"].read()
    assert held == CONTENT, f"the control copy holds {len(held)} bytes unlike the source"

    missing = f"{bucket}/from/absent.bin"
    # Another gateway host may not use the role yet; wait past that fault only, never S3's answer.
    status, body = _settle(ctx, lambda: _dup(ctx, base, "to/refused.bin", missing), _answered_by_s3)
    assert status == 500, f"copying an absent source should give 500, got {status}: {body[:300]!r}"
    got = (_child(body, "Code"), _child(body, "Message"), _child(body, "Key"))
    assert got == ("NoSuchKey", "The specified key does not exist.", "from/absent.bin"), (
        f"S3's refusal surfaced as {got!r}; body {body[:300]!r}"
    )
    assert _probe(s3, bucket, "to/refused.bin") == "404", "the refused copy created its target"

    # Once the source exists, the identical copy succeeds.
    s3.put_object(Bucket=bucket, Key="from/absent.bin", Body=CONTENT[::-1])
    status, body = _settle(ctx, lambda: _dup(ctx, base, "to/refused.bin", missing), _answered_by_s3)
    assert status == 200, f"the same copy after creating its source gave {status}: {body[:300]!r}"
    held = s3.get_object(Bucket=bucket, Key="to/refused.bin")["Body"].read()
    assert held == CONTENT[::-1], "the copy made after the source appeared holds other bytes"


def _bucket_for_run(ctx, s3, bucket: str) -> None:
    """Create the tagged bucket this check owns; cleanup deletes its objects and the bucket."""
    request = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        request["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**request)
    ctx.on_cleanup(lambda: _empty_then_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})


def _duplicator_role(ctx, bucket: str) -> str:
    """API Gateway's role: read from/, write to/, and list ``bucket`` so a miss reads as 404."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-dup-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": f"arn:aws:s3:::{bucket}"},
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{bucket}/from/*"},
        {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/to/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="duplicator", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role_policy(RoleName=role,
                                                               PolicyName="duplicator"),
                                "NoSuchEntity"))
    return arn


def _duplicate_api(ctx, ag, bucket: str, role_arn: str) -> str:
    """PUT /dup?key=... whose X-Source method header becomes x-amz-copy-source."""
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-dup-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="dup")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.key": True,
                           "method.request.header.X-Source": True},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        credentials=role_arn,
        requestParameters={
            "integration.request.path.key": "method.request.querystring.key",
            "integration.request.header.x-amz-copy-source": "method.request.header.X-Source",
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


def _dup(ctx, base: str, key: str, source: str):
    """(status, body) of one SigV4-signed bodiless PUT /dup?key=``key`` copying ``source``."""
    url = f"{base}/dup?{urllib.parse.urlencode({'key': key})}"
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    aws_req = AWSRequest(method="PUT", url=url, data=b"",
                         headers={"Accept": "application/xml", "X-Source": source})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(aws_req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    http_req = urllib.request.Request(url, data=b"", method="PUT", headers=dict(aws_req.headers))
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _answered_by_s3(seen) -> bool:
    """False for no answer, API Gateway's own JSON 500 or S3's AccessDenied: all three mean the
    fresh role or its inline policy has not propagated yet."""
    own_fault = seen[0] == 500 and seen[1] == b'{"message": "Internal server error"}'
    return seen[0] is not None and not own_fault and _child(seen[1], "Code") != "AccessDenied"


def _settle(ctx, go, ready=lambda seen: seen[0] == 200):
    """``go()`` until ``ready``, at most 10 calls, while the new stage and role propagate."""
    pause, seen = 1.0, None
    for _ in range(10):
        try:
            seen = go()
        except urllib.error.URLError as exc:
            seen = (None, str(exc.reason).encode())
        left = ctx.time_left()
        if ready(seen) or (left is not None and left < pause + 30):
            return seen
        time.sleep(pause)
        pause = min(pause * 2, 15.0)
    return seen


def _child(body: bytes, name: str):
    """Text of the ``name`` child of an S3 error document, or None if missing or not XML."""
    try:
        hit = ET.fromstring(body).find(name)
    except ET.ParseError:
        return None
    return None if hit is None else hit.text


def _probe(s3, bucket: str, key: str) -> str:
    """'200' if HeadObject finds ``key``, else the error code it returns."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


def _drop_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi; its per-account throttle is retried with backoff, 8 tries at most."""
    pause = 2.0
    for turn in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or turn == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _empty_then_delete(s3, bucket: str) -> None:
    """Remove every object and then the bucket; NoSuchBucket is already done."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            gone = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _unless_gone(undo, *codes: str):
    """Cleanup calling ``undo``; only the resource's not-found ``codes`` mean already deleted."""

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
