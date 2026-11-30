"""s3-proxy-put-outside-role-policy-prefix-rejected-with-500."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-proxy-put-outside-role-policy-prefix-rejected-with-500"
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


def _s3_error(body: bytes) -> dict:
    """The child elements of the S3 ``<Error>`` document passed through as the method body."""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        raise AssertionError(f"the 500 body is not S3's XML error: {body[:300]!r}") from exc
    assert root.tag == "Error", f"expected an <Error> document, got <{root.tag}>: {body[:300]!r}"
    return {child.tag: child.text for child in root}


def _grant(iam, role: str, policy_name: str, resource: str) -> None:
    iam.put_role_policy(RoleName=role, PolicyName=policy_name, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject", "Resource": resource}]}))


def _head_code(s3, bucket: str, key: str) -> str:
    """HeadObject's error code for ``key``; raises if the object exists."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists in the bucket, but its PUT was refused")


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An S3 proxy PUT runs as the integration's credentials role: a key outside the role's
    policy is refused by S3, mapped to the default 500 and not stored, until the policy allows it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-content-encodings-examples-image-s3.html
    """
    apigw, iam, s3 = ctx.client("apigateway"), ctx.client("iam"), ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-scope-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})

    role = ctx.unique_name("sim2real-xsvc-scopeput-")
    policy_name = "put-scoped"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(lambda r=role: _drop_role(iam, r, policy_name))
    _grant(iam, role, policy_name, f"arn:aws:s3:::{bucket}/inbox/*")

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-scopeapi-"),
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

    base = ctx.api_url(api_id, "v1")
    headers = {"Content-Type": "application/octet-stream", "Accept": "application/json"}
    allowed, outside = "inbox/accepted.bin", "outbox/refused.bin"
    data = bytes([0x00, 0xFE, 0x7F, 0x80]) * 16
    allowed_url = f"{base}/s3?key={urllib.parse.quote(allowed, safe='')}"
    outside_url = f"{base}/s3?key={urllib.parse.quote(outside, safe='')}"
    _await_dns(base)
    _until_200(lambda: _signed(ctx, "PUT", allowed_url, data, headers))
    stored = s3.get_object(Bucket=bucket, Key=allowed)["Body"].read()
    assert stored == data, f"the allowed key holds {stored[:24]!r}, not the {len(data)} sent bytes"

    status, body = _signed(ctx, "PUT", outside_url, data, headers)
    assert status == 500, (
        f"S3's 403 for a key outside the role policy should take the default 500; got {status!r} "
        f"body {body[:300]!r}")
    err = _s3_error(body)
    assert err.get("Code") == "AccessDenied", (
        f"expected S3's AccessDenied for the integration role, got code {err.get('Code')!r}")
    msg = err.get("Message") or ""
    # The assumed-role session name is chosen by API Gateway, so only its shape is graded.
    head_part = f"User: arn:aws:sts::{ctx.account}:assumed-role/{role}/"
    tail_part = (
        f" is not authorized to perform: s3:PutObject on resource: \"arn:aws:s3:::{bucket}/"
        f"{outside}\" because no identity-based policy allows the s3:PutObject action")
    assert msg.startswith(head_part) and msg.endswith(tail_part), (
        f"S3's AccessDenied should name the assumed integration role and the refused key; "
        f"got {msg[:300]!r}")
    session = msg[len(head_part):len(msg) - len(tail_part)]
    assert re.fullmatch(r"[\w+=,.@-]{2,64}", session), (
        f"the assumed-role session segment is not a session name: {session!r}")
    head = _head_code(s3, bucket, outside)
    assert head == "404", f"HeadObject on the refused key gave {head!r}, expected 404"

    _grant(iam, role, policy_name, f"arn:aws:s3:::{bucket}/*")
    _until_200(lambda: _signed(ctx, "PUT", outside_url, data, headers))
    stored = s3.get_object(Bucket=bucket, Key=outside)["Body"].read()
    assert stored == data, f"after the grant the key holds {stored[:24]!r}, not the sent bytes"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
