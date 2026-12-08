"""rest-api-s3-delete-method-removes-only-the-named-object."""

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

CHECK = "rest-api-s3-delete-method-removes-only-the-named-object"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

STAGE = "del"


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """DELETE /s3?key=... on an S3 DeleteObject integration maps S3's 204 through 2\\d{2} to 200,
    removes exactly the named key and leaves its neighbours; a repeat DELETE answers 200 too.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    ag, s3 = ctx.client("apigateway"), ctx.client("s3")
    bucket = _bucket(ctx, s3)
    for key, data in (("doomed.txt", b"remove me"), ("kept.txt", b"leave me")):
        s3.put_object(Bucket=bucket, Key=key, Body=data)
    role_arn = _deleter_role(ctx, bucket)
    api_id = _delete_api(ctx, ag, bucket, role_arn)
    base = ctx.api_url(api_id, STAGE)
    _host_resolves(ctx, base)

    status, body = _patient(ctx, lambda: _delete(ctx, base, "doomed.txt"))
    assert (status, body) == (200, b""), f"DELETE of a present key gave {status}: {body[:300]!r}"
    assert _head(s3, bucket, "doomed.txt") == "404", "the deleted key still answers HeadObject"
    kept = s3.get_object(Bucket=bucket, Key="kept.txt")["Body"].read()
    assert kept == b"leave me", f"the neighbouring key changed to {kept!r}"
    listed = sorted(o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", []))
    assert listed == ["kept.txt"], f"after one DELETE the bucket lists {listed!r}"

    # S3 answers a delete of an absent key with 204 as well, so the method still maps it to 200.
    # Another gateway host may not use the role yet; wait past that fault only, never S3's answer.
    status, body = _patient(ctx, lambda: _delete(ctx, base, "doomed.txt"), _s3_answered)
    assert (status, body) == (200, b""), f"a repeat DELETE gave {status}: {body[:300]!r}"
    assert _head(s3, bucket, "kept.txt") == "200", "a repeat DELETE removed the neighbouring key"


def _bucket(ctx, s3) -> str:
    """This run's bucket, tagged, with an emptying delete registered."""
    name = ctx.unique_name("sim2real-xsvc-del-").lower()[:63]
    args = {"Bucket": name}
    if ctx.region != "us-east-1":  # us-east-1 is the one Region that takes no LocationConstraint
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)
    ctx.on_cleanup(lambda: _purge(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _deleter_role(ctx, bucket: str) -> str:
    """The role the integration runs as, allowed s3:DeleteObject in ``bucket`` and nothing more."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-del-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:DeleteObject", "Resource": f"arn:aws:s3:::{bucket}/*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="deleter", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role_policy(RoleName=name, PolicyName="deleter"),
                             "NoSuchEntity"))
    return arn


def _delete_api(ctx, ag, bucket: str, role_arn: str) -> str:
    """DELETE /s3?key=... proxied to DeleteObject on ``bucket``/key."""
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-xsvc-del-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _delete_api_paced(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="s3")["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="DELETE",
                  authorizationType="AWS_IAM",
                  requestParameters={"method.request.querystring.key": True})
    ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="DELETE", type="AWS",
        integrationHttpMethod="DELETE",
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        credentials=role_arn,
        requestParameters={"integration.request.path.key": "method.request.querystring.key"},
        passthroughBehavior="WHEN_NO_MATCH",
    )
    for code in ("200", "500"):
        ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="DELETE",
                               statusCode=code)
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="DELETE",
                                statusCode="500")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="DELETE",
                                statusCode="200", selectionPattern=r"2\d{2}")
    ag.create_deployment(restApiId=api_id, stageName=STAGE)
    return api_id


def _delete(ctx, base: str, key: str):
    """(status, body) of one SigV4-signed DELETE /s3?key=``key``."""
    url = f"{base}/s3?{urllib.parse.urlencode({'key': key})}"
    keys = ctx.client("sts")._request_signer._credentials.get_frozen_credentials()
    prepared = AWSRequest(method="DELETE", url=url, headers={"Accept": "application/json"})
    SigV4Auth(keys, "execute-api", ctx.region).add_auth(prepared)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    outgoing = urllib.request.Request(url, method="DELETE", headers=dict(prepared.headers))
    try:
        with urllib.request.urlopen(outgoing, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _s3_answered(result) -> bool:
    """False for no answer, API Gateway's own JSON 500 or an S3 AccessDenied document: each means
    the fresh role or its inline policy has not propagated yet."""
    gateway_500 = result[0] == 500 and result[1] == b'{"message": "Internal server error"}'
    denied = result[0] == 500 and b"<Code>AccessDenied</Code>" in result[1]
    return result[0] is not None and not gateway_500 and not denied


def _patient(ctx, attempt, done=lambda result: result[0] == 200):
    """``attempt()`` up to 10 times until ``done``, while the stage resolves and the role works."""
    gap, result = 1.0, None
    for _ in range(10):
        try:
            result = attempt()
        except urllib.error.URLError as exc:
            result = (None, str(exc.reason).encode())
        left = ctx.time_left()
        if done(result) or (left is not None and left < gap + 30):
            return result
        time.sleep(gap)
        gap = min(gap * 2, 10.0)
    return result


def _head(s3, bucket: str, key: str) -> str:
    """'200' for a present key, else HeadObject's error code."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


def _delete_api_paced(ag, api_id: str) -> None:
    """DeleteRestApi with a bounded backoff on its per-account throttle (8 tries), else raise."""
    gap = 2.0
    for n in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or n == 7:
                raise
        time.sleep(gap)
        gap = min(gap * 1.5, 20.0)


def _purge(s3, bucket: str) -> None:
    """Remove the objects and the bucket; NoSuchBucket means nothing is left."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tolerate(undo, *codes: str):
    """A cleanup for ``undo`` that treats only ``codes`` as already deleted."""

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
