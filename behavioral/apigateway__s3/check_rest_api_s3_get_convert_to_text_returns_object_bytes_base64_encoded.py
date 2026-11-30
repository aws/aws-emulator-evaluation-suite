"""rest-api-s3-get-convert-to-text-returns-object-bytes-base64-encoded."""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-s3-get-convert-to-text-returns-object-bytes-base64-encoded"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "fetch"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """With application/octet-stream a binary media type, a GET whose S3 integration response sets
    contentHandling CONVERT_TO_TEXT returns the object's bytes to a text-accepting caller as their
    base64 encoding, byte for byte.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-b64get-")
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _clear_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = ctx.unique_name("pic-")
    # A PNG-like header and every byte value: invalid UTF-8, so only base64 carries it intact.
    content = b"\x89PNG\r\n\x1a\n" + key.encode() + bytes(range(255, -1, -1))
    s3.put_object(Bucket=bucket, Key=key, Body=content, ContentType="application/octet-stream")

    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-b64get-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_is_fine(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    ctx.on_cleanup(_gone_is_fine(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read"),
                                 "NoSuchEntity"))

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-b64get-api-"), tags={"sim2real": CHECK},
        binaryMediaTypes=["application/octet-stream"],
    )["id"]
    ctx.on_cleanup(_gone_is_fine(
        lambda: ctx.client("apigateway").delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="{item}")["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="AWS_IAM",
                  requestParameters={"method.request.path.item": True})
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{object}}",
        credentials=role_arn,
        requestParameters={"integration.request.path.object": "method.request.path.item"},
        passthroughBehavior="WHEN_NO_MATCH",
    )
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                contentHandling="CONVERT_TO_TEXT")
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    url = f"{ctx.api_url(api_id, STAGE)}/{key}"

    status, raw = _get_until_served(ctx, url)
    assert status == 200, f"GET /{key}: expected 200, got {status}: {raw[:300]!r}"
    expected = base64.b64encode(content)
    assert raw == expected, (
        f"the body must be the {len(expected)}-byte base64 of the {len(content)}-byte object, got "
        f"{len(raw)} bytes starting {raw[:40]!r}"
    )
    assert base64.b64decode(raw) == s3.get_object(Bucket=bucket, Key=key)["Body"].read(), (
        "the decoded body must equal the object S3 serves directly"
    )


def _get_until_served(ctx, url):
    """Signed GETs, backing off while the fresh role becomes usable (10 attempts at most)."""
    pause = 2.0
    for _ in range(10):
        status, raw = _signed_get(ctx, url)
        if status == 200:
            break
        if ctx.time_left() is not None and ctx.time_left() < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    return status, raw


def _signed_get(ctx, url):
    """(status, raw body bytes) of one execute-api SigV4 GET accepting a text type."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="GET", url=url, headers={"Accept": "text/plain"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    sent = urllib.request.Request(url, method="GET", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(sent, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _clear_bucket(s3, bucket):
    """Delete the bucket's objects, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _gone_is_fine(undo, *codes):
    """A teardown for ``undo``; only the listed not-found codes count as already deleted."""

    def teardown():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return teardown


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
