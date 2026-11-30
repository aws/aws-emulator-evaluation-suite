"""apigw-s3-integration-maps-object-response-headers."""
from __future__ import annotations

import http.client
import json
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-s3-integration-maps-object-response-headers"
GROUP = "cross-service"
SERVICES = ['apigateway', 'iam', 's3']


def _c(fn, **kw):
    """Call an apigateway op, retrying only its per-account mutation throttle."""
    for attempt in range(10):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(4.0, 0.3 * (2 ** attempt)))
    raise RuntimeError("unreachable")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises, except the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rest_api(ctx, **extra):
    """A REST API registered for teardown; returns (api_id, root_resource_id)."""
    ag = ctx.client("apigateway")
    api_id = _c(ag.create_rest_api, name=ctx.unique_name("sim2real-behav-apigw-"),
                tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_rest_api, restApiId=api_id), "NotFoundException"))
    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root_id


def _deploy(ctx, api_id, stage, **kw):
    """A deployment into a new stage, the stage registered for teardown; returns the deployment id."""
    ag = ctx.client("apigateway")
    dep = _c(ag.create_deployment, restApiId=api_id, stageName=stage, **kw)["id"]
    ctx.on_cleanup(_teardown(lambda: _c(ag.delete_stage, restApiId=api_id, stageName=stage),
                             "NotFoundException"))
    return dep


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _request(ctx, method, url, headers=None, body=None):
    """One raw HTTP request; returns (status, lowercased headers, body bytes). 4xx/5xx are results."""
    u = urllib.parse.urlsplit(url)
    conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    kw = {"context": _ssl_context(ctx.http_verify)} if u.scheme == "https" else {}
    conn = conn_cls(u.netloc, timeout=25, **kw)
    try:
        conn.request(method, u.path + (f"?{u.query}" if u.query else ""), body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
    finally:
        conn.close()


def _poll(probe, predicate, description, timeout_s=150.0, interval_s=3.0):
    """Poll probe() until predicate holds (stage/permission propagation); raise on the deadline."""
    deadline = time.monotonic() + timeout_s
    last = None
    while True:
        try:
            last = probe()
        except OSError as exc:
            last = ("connection error", repr(exc))
        else:
            if predicate(last):
                return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description}: not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _stage_url(ctx, api_id, stage, path):
    return f"{ctx.rest_api_url(api_id, stage)}/{path.lstrip('/')}"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An S3 GetObject AWS integration maps the object's ETag, Last-Modified and Content-Length
    response headers onto the method response, alongside Content-Type, with the object's values."""
    ag, s3, iam = ctx.client("apigateway"), ctx.client("s3"), ctx.client("iam")
    bucket = ctx.unique_name("sim2real-behav-obj-")
    kw = {} if ctx.region == "us-east-1" else {"CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **kw)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="note.txt", Body=b"hello", ContentType="text/plain")
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="note.txt"))
    head = s3.head_object(Bucket=bucket, Key="note.txt")
    role_name = ctx.unique_name("sim2real-behav-role-")
    role_arn = iam.create_role(RoleName=role_name, Path="/sim2real/", AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
            "Service": "apigateway.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    iam.put_role_policy(RoleName=role_name, PolicyName="read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                "Resource": f"arn:aws:s3:::{bucket}/*"}]}))
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read"))
    api_id, root = _rest_api(ctx, endpointConfiguration={"types": ["REGIONAL"]})
    res = _c(ag.create_resource, restApiId=api_id, parentId=root, pathPart="{key}")["id"]
    _c(ag.put_method, restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE",
       requestParameters={"method.request.path.key": True})
    _c(ag.put_integration, restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
       integrationHttpMethod="GET", uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
       credentials=role_arn, requestParameters={"integration.request.path.key": "method.request.path.key"})
    mapping = {"ETag": "ETag", "X-Object-Modified": "Last-Modified", "X-Object-Length": "Content-Length",
               "Content-Type": "Content-Type"}
    _c(ag.put_method_response, restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
       responseParameters={f"method.response.header.{h}": False for h in mapping})
    _c(ag.put_integration_response, restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
       responseParameters={f"method.response.header.{h}": f"integration.response.header.{s}"
                           for h, s in mapping.items()})
    _deploy(ctx, api_id, "live")
    url = _stage_url(ctx, api_id, "live", "/note.txt")
    status, headers, body = _poll(lambda: _request(ctx, "GET", url), lambda r: r[0] == 200, f"GET {url}")
    assert body == b"hello", f"expected the object's bytes, got {body!r}"
    assert headers.get("content-type") == "text/plain", f"Content-Type was {headers.get('content-type')!r}"
    assert headers.get("etag") == head["ETag"], f"expected ETag {head['ETag']!r}, got {headers.get('etag')!r}"
    assert headers.get("x-object-length") == "5", f"expected X-Object-Length '5', got {headers.get('x-object-length')!r}"
    assert headers.get("x-object-modified"), f"expected the object's Last-Modified, got {headers.get('x-object-modified')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
