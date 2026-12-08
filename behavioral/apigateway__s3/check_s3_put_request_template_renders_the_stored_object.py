"""s3-put-request-template-renders-the-stored-object."""

from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-put-request-template-renders-the-stored-object"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "shape"
PREFIX = "sim2real-xsvc-shape-"
TEMPLATE = (
    '{"name":$input.json(\'$.name\'),"count":$input.path(\'$.items\').size(),'
    '"item":"$input.params(\'item\')","verb":"$context.httpMethod"}'
)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A JSON request mapping template on an S3 PUT integration is rendered against the client's body,
    path and context, and S3 stores the rendered document rather than the body the client sent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx, s3)
    role_arn = _gateway_writer(ctx, bucket)

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name(PREFIX),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    item = ag.create_resource(restApiId=api_id, parentId=root, pathPart="{item}")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=item, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.item": True},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=item, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{object}}",
        credentials=role_arn,
        requestParameters={"integration.request.path.object": "method.request.path.item"},
        requestTemplates={"application/json": TEMPLATE},
        passthroughBehavior="WHEN_NO_TEMPLATES",
    )
    for status, pattern in (("200", r"2\d{2}"), ("500", None)):
        ag.put_method_response(restApiId=api_id, resourceId=item, httpMethod="PUT",
                               statusCode=status)
        response = {"restApiId": api_id, "resourceId": item, "httpMethod": "PUT",
                    "statusCode": status}
        if pattern:
            response["selectionPattern"] = pattern
        ag.put_integration_response(**response)
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    base = ctx.api_url(api_id, STAGE)

    key = ctx.unique_name("doc-")
    who = ctx.unique_name("caller-")
    sent = json.dumps({"name": who, "items": [3, 1, 4, 1, 5], "dropped": "not in the template"})
    status, reply = _until_accepted(
        ctx, f"{base}/{key}", sent.encode(), {"Content-Type": "application/json"}
    )
    assert status == 200, f"PUT /{key}: expected 200, got {status}: {reply[:300]!r}"

    stored = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    expected = f'{{"name":"{who}","count":5,"item":"{key}","verb":"PUT"}}'.encode()
    assert stored == expected, f"expected the rendered template {expected!r}, got {stored!r}"
    assert json.loads(stored)["count"] == 5, f"the rendered document must parse as JSON: {stored!r}"


def _own_bucket(ctx, s3):
    """A fresh tagged bucket, emptied and removed at the end."""
    name = ctx.unique_name(PREFIX)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _empty_and_delete(s3, name):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
        doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if doomed:
            s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
    s3.delete_bucket(Bucket=name)


def _gateway_writer(ctx, bucket):
    """A role only API Gateway may assume, allowed s3:PutObject in ``bucket``."""
    iam = ctx.client("iam")
    name = ctx.unique_name(PREFIX)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="put-objects", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="put-objects"), "NoSuchEntity"))
    return arn


def _until_accepted(ctx, url, body, headers):
    """Repeat a signed PUT while the new stage host or role is not yet usable (at most 10 tries)."""
    pause = 2.0
    status, reply = None, b""
    for _ in range(10):
        try:
            status, reply = _signed(ctx, "PUT", url, body, headers)
        except urllib.error.URLError as exc:
            # A new API's host name can take a short while to resolve.
            status, reply = None, str(exc.reason).encode()
        if status == 200:
            break
        left = ctx.time_left()
        if left is not None and left < pause + 30:
            break
        time.sleep(pause)
        pause = min(pause * 1.7, 12.0)
    return status, reply


def _signed(ctx, method, url, body, headers):
    """(status, body bytes) of one SigV4-signed execute-api request."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method=method, url=url, data=body, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=body, method=method, headers=dict(req.headers.items()))
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _teardown(undo, *gone):
    """A cleanup running ``undo``; only the resource's own not-found codes count as done."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
