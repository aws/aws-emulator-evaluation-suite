"""rest-api-s3-put-outside-role-prefix-rejected-and-writes-nothing."""

from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-s3-put-outside-role-prefix-rejected-and-writes-nothing"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "scoped"


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """An S3 integration's credentials role scoped to one key prefix lets a CONVERT_TO_BINARY PUT
    write decoded bytes under it, while the same PUT to another prefix is refused by S3 with
    AccessDenied, surfaced as the mapped 4xx, and leaves no object behind.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-scope-")
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete(ctx.client("s3"), bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role_name, role_arn = _scoped_role(ctx, f"arn:aws:s3:::{bucket}/granted/*")

    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-scope-api-"), tags={"sim2real": CHECK}
    )["id"]
    ctx.on_cleanup(_ok_if_absent(
        lambda: ctx.client("apigateway").delete_rest_api(restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    prefix_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="{prefix}")["id"]
    name_id = ag.create_resource(restApiId=api_id, parentId=prefix_id, pathPart="{name}")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=name_id, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.prefix": True, "method.request.path.name": True},
    )
    ag.put_integration(
        restApiId=api_id, resourceId=name_id, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{p}}/{{n}}",
        credentials=role_arn,
        requestParameters={
            "integration.request.path.p": "method.request.path.prefix",
            "integration.request.path.n": "method.request.path.name",
        },
        passthroughBehavior="WHEN_NO_MATCH",
        contentHandling="CONVERT_TO_BINARY",
    )
    for status, pattern in (("200", ""), ("403", "403")):
        ag.put_method_response(restApiId=api_id, resourceId=name_id, httpMethod="PUT",
                               statusCode=status)
        ag.put_integration_response(restApiId=api_id, resourceId=name_id, httpMethod="PUT",
                                    statusCode=status, selectionPattern=pattern)
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    base = ctx.api_url(api_id, STAGE)

    payload = b"\x89\x00\xc3" + ctx.unique_name("scoped-").encode() + b"\xff\x01"
    body = base64.b64encode(payload)
    name = ctx.unique_name("item-")

    # Positive control: the granted prefix stores the decoded bytes.
    status, text = _put_with_backoff(ctx, f"{base}/granted/{name}", body)
    assert status == 200, f"PUT /granted/{name}: expected 200, got {status}: {text[:300]!r}"
    stored = s3.get_object(Bucket=bucket, Key=f"granted/{name}")["Body"].read()
    assert stored == payload, f"granted object must hold the decoded bytes, got {stored[:24]!r}"

    # The one broken thing: a prefix the role's policy does not cover.
    status, text = _signed_put(ctx, f"{base}/other/{name}", body)
    assert status == 403, f"PUT /other/{name}: expected 403, got {status}: {text[:300]!r}"
    code = _xml_text(text, "Code")
    message = _xml_text(text, "Message")
    denial = _denial_without_session(message or "", f"assumed-role/{role_name}/")
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{role_name}/<session> is not authorized "
        f"to perform: s3:PutObject on resource: \"arn:aws:s3:::{bucket}/other/{name}\""
    )
    assert (code, denial) == ("AccessDenied", expected), (
        f"expected S3 AccessDenied with {expected!r}, got code {code!r} message {message!r}"
    )
    try:
        s3.head_object(Bucket=bucket, Key=f"other/{name}")
        raise AssertionError(f"the refused PUT must write nothing, but other/{name} exists")
    except ClientError as exc:
        missing = exc.response["Error"]["Code"]
        assert missing == "404", f"expected HeadObject 404 for other/{name}, got {missing!r}"

    # The identical call to the granted prefix still succeeds after the refusal.
    status, text = _signed_put(ctx, f"{base}/granted/{name}-again", body)
    assert status == 200, f"PUT /granted/{name}-again: expected 200, got {status}: {text[:300]!r}"
    again = s3.get_object(Bucket=bucket, Key=f"granted/{name}-again")["Body"].read()
    assert again == payload, f"second granted object must hold the decoded bytes, got {again!r}"


def _xml_text(document, tag):
    """The text of the first ``<tag>`` element of an S3 error document, or None."""
    found = re.search(rf"<{tag}>(.*?)</{tag}>", document, re.S)
    return found.group(1).replace("&quot;", '"') if found else None


def _denial_without_session(message, role_marker):
    """The denial sentence with the role session name masked and the policy-evaluation clause
    dropped: neither is part of the refusal's contract."""
    head, sep, rest = message.partition(role_marker)
    _, gap, tail = rest.partition(" ")
    return head + sep + "<session>" + gap + tail.split(" because ", 1)[0] if sep else message


def _scoped_role(ctx, object_arn):
    """(name, arn) of a role API Gateway assumes that may PutObject only on ``object_arn``."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-scope-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ok_if_absent(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="granted-prefix", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject", "Resource": object_arn}],
    }))
    ctx.on_cleanup(_ok_if_absent(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="granted-prefix"),
        "NoSuchEntity"))
    return name, arn


def _put_with_backoff(ctx, url, body):
    """Signed PUTs until a 200, while the fresh role propagates to API Gateway (10 at most)."""
    pause = 2.0
    for _ in range(10):
        status, text = _signed_put(ctx, url, body)
        left = ctx.time_left()
        if status == 200 or (left is not None and left < pause + 30):
            break
        time.sleep(pause)
        pause = min(pause * 1.6, 10.0)
    return status, text


def _signed_put(ctx, url, body):
    """(status, text) of one SigV4-signed text/plain PUT to the stage."""
    frozen = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    req = AWSRequest(method="PUT", url=url, data=body, headers={"Content-Type": "text/plain"})
    SigV4Auth(frozen, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    outgoing = urllib.request.Request(url, data=body, method="PUT", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=30, context=tls) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _empty_and_delete(s3, bucket):
    """Remove the bucket's objects and then the bucket; NoSuchBucket means already gone."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            batch = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _ok_if_absent(undo, *codes):
    """A teardown calling ``undo`` that tolerates only the given not-found codes."""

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
