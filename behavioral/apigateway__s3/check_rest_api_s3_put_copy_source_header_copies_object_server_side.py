"""rest-api-s3-put-copy-source-header-copies-object-server-side."""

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

CHECK = "rest-api-s3-put-copy-source-header-copies-object-server-side"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "copy"
S3_NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
ORIGINAL = b"original object \x00\x7f\xff bytes " * 40


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A bodiless PUT whose method header is mapped to x-amz-copy-source turns the S3 integration
    into CopyObject: the target key gets the source's bytes and the CopyObjectResult passes through.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/request-response-data-mappings.html
    """
    ag, s3 = ctx.client("apigateway"), ctx.client("s3")
    bucket = _copy_bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key="source/original.bin", Body=ORIGINAL)
    role_arn = _copier_role(ctx, bucket)
    api_id = _copy_api(ctx, ag, bucket, role_arn)
    base = ctx.api_url(api_id, STAGE)
    _host_resolves(ctx, base)

    source = f"{bucket}/source/original.bin"
    status, body = _retry_200(ctx, lambda: _copy(ctx, base, "copies/duplicate.bin", source))
    assert status == 200, f"the copy PUT gave {status}: {body[:300]!r}"
    try:
        result = ET.fromstring(body)
    except ET.ParseError as exc:
        raise AssertionError(f"the copy PUT returned no S3 XML result: {body[:300]!r}") from exc
    assert result.tag == f"{S3_NS}CopyObjectResult", f"root element was {result.tag!r}"

    copied = s3.get_object(Bucket=bucket, Key="copies/duplicate.bin")
    data = copied["Body"].read()
    assert data == ORIGINAL, f"the copy holds {len(data)} bytes that differ from the source"
    etag = result.findtext(f"{S3_NS}ETag")
    assert etag == copied["ETag"], (
        f"the passed-through result names ETag {etag!r}, the stored copy has {copied['ETag']!r}"
    )
    still = s3.get_object(Bucket=bucket, Key="source/original.bin")["Body"].read()
    assert still == ORIGINAL, "the copy changed or removed the source object"


def _copy_bucket(ctx, s3) -> str:
    """The run's own tagged bucket; cleanup removes its objects and then it."""
    bucket = ctx.unique_name("sim2real-xsvc-copy-").lower()[:63]
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(lambda: _wipe(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return bucket


def _copier_role(ctx, bucket: str) -> str:
    """API Gateway's role: read the source prefix and write the copies prefix of ``bucket``."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-copy-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject",
         "Resource": f"arn:aws:s3:::{bucket}/source/*"},
        {"Effect": "Allow", "Action": "s3:PutObject",
         "Resource": f"arn:aws:s3:::{bucket}/copies/*"},
    ]}
    iam.put_role_policy(RoleName=role, PolicyName="copier", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_unless_missing(lambda: iam.delete_role_policy(RoleName=role,
                                                                  PolicyName="copier"),
                                   "NoSuchEntity"))
    return arn


def _copy_api(ctx, ag, bucket: str, role_arn: str) -> str:
    """PUT /copy?key=... mapping the X-Copy-From method header onto x-amz-copy-source."""
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-copy-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _api_delete(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="copy")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.querystring.key": True,
                           "method.request.header.X-Copy-From": True},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        credentials=role_arn,
        requestParameters={
            "integration.request.path.key": "method.request.querystring.key",
            "integration.request.header.x-amz-copy-source": "method.request.header.X-Copy-From",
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


def _copy(ctx, base: str, key: str, source: str):
    """(status, body) of one SigV4-signed empty PUT /copy?key=``key`` naming ``source``."""
    url = f"{base}/copy?{urllib.parse.urlencode({'key': key})}"
    creds = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="PUT", url=url, data=b"",
                        headers={"Accept": "application/xml", "X-Copy-From": source})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    req = urllib.request.Request(url, data=b"", method="PUT", headers=dict(signed.headers))
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _retry_200(ctx, fire):
    """``fire()`` up to 10 times until a 200 while the stage host and the role become usable."""
    nap, got = 1.0, None
    for _ in range(10):
        try:
            got = fire()
        except urllib.error.URLError as exc:
            got = (None, str(exc.reason).encode())
        left = ctx.time_left()
        if got[0] == 200 or (left is not None and left < nap + 30):
            return got
        time.sleep(nap)
        nap = min(nap * 2, 10.0)
    return got


def _api_delete(ag, api_id: str) -> None:
    """DeleteRestApi with bounded backoff (8 tries) on its account-level throttle."""
    nap = 2.0
    for k in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or k == 7:
                raise
        time.sleep(nap)
        nap = min(nap * 1.5, 20.0)


def _wipe(s3, bucket: str) -> None:
    """Delete all objects, then the bucket; NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            items = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if items:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": items})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _unless_missing(undo, *codes: str):
    """A cleanup calling ``undo``; only the not-found ``codes`` are treated as success."""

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
