"""s3-path-override-takes-bucket-and-encoded-nested-key-from-the-client-path."""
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

CHECK = "s3-path-override-takes-bucket-and-encoded-nested-key-from-the-client-path"
GROUP = "path-override"
SERVICES = ["apigateway", "iam"]

_STAGE = "files"
_NESTED = "reports/2024/q1.txt"
_FLAT = "q1.txt"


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


def _purge_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account: its throttle alone is retried, a bounded number of times."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))


def _purge_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _purge_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _bucket(ctx, s3, label: str, objects: dict) -> str:
    name = ctx.unique_name(f"sim2real-xsvc-po-{label}-").lower()[:63]
    # us-east-1 is S3's default Region and takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **where)
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for key, body in objects.items():
        s3.put_object(Bucket=name, Key=key, Body=body)
    return name


def _get(ctx, url: str) -> tuple[int | None, bytes]:
    """One SigV4 (execute-api) GET: (status, body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    out = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        return None, repr(err).encode()


def _served(ctx, url: str, want: bytes) -> tuple[int | None, bytes]:
    """GET until the stage serves ``want``, within a bound: a new stage's host and the role's grant
    reach every endpoint late, and S3's refusal meanwhile arrives under the default 200 mapping."""
    deadline = time.monotonic() + min(120.0, max((ctx.time_left() or 900.0) - 60, 10))
    while True:
        status, body = _get(ctx, url)
        if (status, body) == (200, want) or time.monotonic() > deadline:
            return status, body
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An S3 path-override integration reads the bucket and key the client names in the URL: an
    encoded slash in the key segment reaches the nested object, and the bucket segment picks the bucket.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    apigw, iam, s3 = ctx.client("apigateway"), ctx.client("iam"), ctx.client("s3")
    first = _bucket(ctx, s3, "a", {_NESTED: b"nested object in the first bucket",
                                   _FLAT: b"flat object in the first bucket"})
    second = _bucket(ctx, s3, "b", {_NESTED: b"nested object in the second bucket"})

    role, policy = ctx.unique_name("sim2real-xsvc-po-read-")[:64], "read-two-buckets"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _purge_role(iam, role, policy), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": [f"arn:{partition}:s3:::{first}/*", f"arn:{partition}:s3:::{second}/*"]}]}))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-po-api-"), description="sim2real path override",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _purge_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    folder = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{folder}")["id"]
    item = apigw.create_resource(restApiId=api_id, parentId=folder, pathPart="{item}")["id"]
    apigw.put_method(restApiId=api_id, resourceId=item, httpMethod="GET",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.path.folder": True,
                                        "method.request.path.item": True})
    apigw.put_integration(
        restApiId=api_id, resourceId=item, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=role_arn,
        uri=f"arn:{partition}:apigateway:{ctx.region}:s3:path/{{bucket}}/{{object}}",
        requestParameters={"integration.request.path.bucket": "method.request.path.folder",
                           "integration.request.path.object": "method.request.path.item"})
    apigw.put_method_response(restApiId=api_id, resourceId=item, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=item, httpMethod="GET",
                                   statusCode="200", selectionPattern="")
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)
    encoded = _NESTED.replace("/", "%2F")

    cases = [(first, encoded, b"nested object in the first bucket"),
             (second, encoded, b"nested object in the second bucket"),
             (first, _FLAT, b"flat object in the first bucket")]
    for bucket, key, want in cases:
        status, body = _served(ctx, f"{base}/{bucket}/{key}", want)
        assert (status, body) == (200, want), (
            f"GET of key segment {key!r} in the {'first' if bucket == first else 'second'} bucket "
            f"returned {status!r} {body[:200]!r}, expected {want!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
