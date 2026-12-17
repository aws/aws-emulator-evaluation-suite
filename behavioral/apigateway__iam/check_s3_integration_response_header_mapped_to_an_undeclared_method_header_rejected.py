"""s3-integration-response-header-mapped-to-an-undeclared-method-header-rejected."""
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

CHECK = "s3-integration-response-header-mapped-to-an-undeclared-method-header-rejected"
GROUP = "response-mapping"
SERVICES = ["apigateway", "iam"]

_STAGE = "live"
_HEADER = "X-Object-Etag"
_BODY = b"quarterly,figures\n1,2\n"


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account: back off on that refusal only, then raise."""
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


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Delete every object version in ``bucket``, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _signed_get(ctx, url: str) -> tuple[int, dict, bytes]:
    """A SigV4 (execute-api) GET of ``url``: (status, lowercased headers, body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, headers=dict(req.headers.items()), method="GET")
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    try:
        with urllib.request.urlopen(out, timeout=30, context=tls) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()


def _first_200(ctx, url: str, want: bytes, budget_s: float = 120.0) -> tuple[int, dict, bytes]:
    """GET ``url`` until it serves ``want``: a new stage's host and the role's grant land late, and
    S3's refusal meanwhile arrives under the 200 mapping."""
    deadline = time.monotonic() + min(budget_s, max((ctx.time_left() or 900.0) - 60, 10))
    last: tuple = (None, {}, b"")
    while True:
        try:
            last = _signed_get(ctx, url)
        except urllib.error.URLError as err:
            last = (None, {}, repr(err).encode())
        if (last[0], last[2]) == (200, want) or time.monotonic() > deadline:
            return last
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An S3 integration response that maps a header to a method response header the method never
    declared is refused; once declared, the stage returns S3's ETag for the object in that header.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/request-response-data-mappings.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    apigw, iam, s3 = ctx.client("apigateway"), ctx.client("iam"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-hdr-").lower()[:63]
    key = "report.csv"

    # us-east-1 is S3's default Region and takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=key, Body=_BODY, ContentType="text/csv")
    etag = s3.head_object(Bucket=bucket, Key=key)["ETag"]

    role = ctx.unique_name("sim2real-xsvc-hdr-read-")[:64]
    policy = "read-objects"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role, policy), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:GetObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*"}]}))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-hdr-api-"), description="sim2real header mapping",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{item}")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.path.item": True})
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="AWS",
        integrationHttpMethod="GET", credentials=role_arn,
        uri=f"arn:{partition}:apigateway:{ctx.region}:s3:path/{bucket}/{{object}}",
        requestParameters={"integration.request.path.object": "method.request.path.item"})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                              statusCode="200")

    mapping = {f"method.response.header.{_HEADER}": "integration.response.header.ETag"}
    got = _refusal(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        responseParameters=mapping))
    want = ("BadRequestException",
            "Invalid mapping expression specified: Validation Result: warnings : [], errors : "
            f"[Invalid mapping expression parameter specified: method.response.header.{_HEADER}]")
    assert got == want, f"mapping to an undeclared method header gave {got!r}, expected {want!r}"
    got = _refusal(lambda: apigw.get_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200"))
    want = ("NotFoundException", "Invalid Response status code specified")
    assert got == want, f"the refused integration response reads back as {got!r}, not {want!r}"

    apigw.update_method_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200",
        patchOperations=[{"op": "add", "path": f"/responseParameters/method.response.header.{_HEADER}",
                          "value": "false"}])
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200", responseParameters=mapping)
    stored = apigw.get_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                            statusCode="200")
    assert stored.get("responseParameters") == mapping, (
        f"the accepted integration response stores {stored.get('responseParameters')!r}")

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, headers, body = _first_200(ctx, f"{ctx.api_url(api_id, _STAGE)}/{key}", _BODY)
    assert status == 200, f"GET /{key} answered {status!r}: {body[:300]!r}"
    assert body == _BODY, f"the stage returned {body[:200]!r}, not the stored object"
    assert headers.get(_HEADER.lower()) == etag, (
        f"{_HEADER} carried {headers.get(_HEADER.lower())!r}, expected S3's ETag {etag!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
