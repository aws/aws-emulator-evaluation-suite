"""rest-api-s3-put-convert-to-binary-stores-base64-decoded-object-bytes."""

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

CHECK = "rest-api-s3-put-convert-to-binary-stores-base64-decoded-object-bytes"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "blob"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A PUT whose S3 integration sets contentHandling CONVERT_TO_BINARY writes the base64-decoded
    bytes of a text body to the object, while the same body through an integration with no
    contentHandling is stored as the base64 text itself.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-b64put-")
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _drop_bucket(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    writer_arn = _writer_role(ctx, f"arn:aws:s3:::{bucket}/*")

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-b64put-api-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(
        _swallow_missing(lambda: ctx.client("apigateway").delete_rest_api(restApiId=api_id),
                         "NotFoundException")
    )
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    _object_put_method(ctx, ag, api_id, root_id, "decoded", bucket, writer_arn, "CONVERT_TO_BINARY")
    _object_put_method(ctx, ag, api_id, root_id, "verbatim", bucket, writer_arn, None)
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    base = ctx.api_url(api_id, STAGE)

    marker = ctx.unique_name("blob-").encode()
    # Bytes that are not valid UTF-8, so only a real base64 decode reproduces them.
    blob = b"\x00\xff\xfe\x80" + marker + bytes(range(256))
    text_body = base64.b64encode(blob)
    key = ctx.unique_name("obj-")

    status, reply = _put_until_stored(ctx, f"{base}/decoded/{key}", text_body)
    assert status == 200, f"PUT /decoded/{key}: expected 200, got {status}: {reply[:300]!r}"
    status, reply = _put_until_stored(ctx, f"{base}/verbatim/{key}", text_body)
    assert status == 200, f"PUT /verbatim/{key}: expected 200, got {status}: {reply[:300]!r}"

    decoded = s3.get_object(Bucket=bucket, Key=f"decoded/{key}")["Body"].read()
    assert decoded == blob, (
        f"the CONVERT_TO_BINARY object must hold the {len(blob)} decoded bytes, got "
        f"{len(decoded)} bytes starting {decoded[:24]!r}"
    )
    verbatim = s3.get_object(Bucket=bucket, Key=f"verbatim/{key}")["Body"].read()
    assert verbatim == text_body, (
        f"the object written with no contentHandling must hold the {len(text_body)}-byte base64 "
        f"text unchanged, got {len(verbatim)} bytes starting {verbatim[:24]!r}"
    )


def _object_put_method(ctx, ag, api_id, root_id, folder, bucket, role_arn, handling):
    """PUT /{folder}/{key} writing the request body to s3://bucket/folder/key."""
    folder_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart=folder)["id"]
    key_id = ag.create_resource(restApiId=api_id, parentId=folder_id, pathPart="{key}")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=key_id, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.key": True},
    )
    integration = {
        "restApiId": api_id, "resourceId": key_id, "httpMethod": "PUT", "type": "AWS",
        "integrationHttpMethod": "PUT",
        "uri": f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{folder}/{{object}}",
        "credentials": role_arn,
        "requestParameters": {"integration.request.path.object": "method.request.path.key"},
        "passthroughBehavior": "WHEN_NO_MATCH",
    }
    if handling:
        integration["contentHandling"] = handling
    ag.put_integration(**integration)
    for code, pattern in (("200", ""), ("400", r"4\d{2}")):
        ag.put_method_response(restApiId=api_id, resourceId=key_id, httpMethod="PUT",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=key_id, httpMethod="PUT",
                                    statusCode=code, selectionPattern=pattern)


def _writer_role(ctx, resource_arn):
    """A role API Gateway assumes that may only PutObject on ``resource_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-b64put-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow_missing(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="write", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": resource_arn}],
    }))
    ctx.on_cleanup(_swallow_missing(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="write"), "NoSuchEntity"))
    return arn


def _put_until_stored(ctx, url, body):
    """Signed PUTs, backing off while the new role is not yet usable by API Gateway (max 10)."""
    wait = 2.0
    for _ in range(10):
        status, text = _signed_put(ctx, url, body)
        if status == 200:
            return status, text
        left = ctx.time_left()
        if left is not None and left < wait + 30:
            break
        time.sleep(wait)
        wait = min(wait * 1.6, 10.0)
    return status, text


def _signed_put(ctx, url, body):
    """(status, text) of one execute-api SigV4 PUT of ``body`` as text/plain."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    signed = AWSRequest(method="PUT", url=url, data=body, headers={"Content-Type": "text/plain"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(signed)
    request = urllib.request.Request(url, data=body, method="PUT", headers=dict(signed.headers))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(request, timeout=30, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _drop_bucket(s3, bucket):
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _swallow_missing(undo, *codes):
    """A teardown running ``undo``; only the resource's own not-found codes are swallowed."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
