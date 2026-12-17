"""s3-put-integration-content-handling-patched-to-an-unknown-value-rejected."""
from __future__ import annotations

import base64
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

CHECK = "s3-put-integration-content-handling-patched-to-an-unknown-value-rejected"
GROUP = "content-handling"
SERVICES = ["apigateway", "iam"]

_STAGE = "edge"
# Bytes that are not valid UTF-8, so a decoded upload cannot be mistaken for the text sent.
_RAW = bytes([0x00, 0xFF, 0x10, 0x80, 0xFE, 0x7F, 0xC3, 0x28])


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _remove_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account, so its throttle is waited out a bounded number of times."""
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


def _remove_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _remove_role(iam, role: str, policy: str) -> None:
    try:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role)


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    tls = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
    return tls


def _signed_put(ctx, url: str, body: bytes) -> tuple[int | None, bytes]:
    """One SigV4 (execute-api) PUT of a text/plain body: (status, body)."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="PUT", url=url, data=body, headers={"Content-Type": "text/plain"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=body, headers=dict(req.headers.items()), method="PUT")
    try:
        with urllib.request.urlopen(out, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()
    except urllib.error.URLError as err:
        return None, repr(err).encode()


def _put_until_stored(ctx, s3, url: str, body: bytes, bucket: str, key: str):
    """Repeat the PUT until S3 holds the object: a new stage's host and the integration role's
    grant land late, and S3's refusal meanwhile arrives under the 200 mapping."""
    deadline = time.monotonic() + min(120.0, max((ctx.time_left() or 900.0) - 60, 10))
    while True:
        status, answer = _signed_put(ctx, url, body)
        if status == 200:
            try:
                return status, s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "NoSuchKey":
                    raise
        if time.monotonic() > deadline:
            return status, answer
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Patching an S3 integration's contentHandling to a value other than CONVERT_TO_TEXT or
    CONVERT_TO_BINARY is refused and leaves CONVERT_TO_BINARY, which still decodes uploads, in place.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    apigw, iam, s3 = ctx.client("apigateway"), ctx.client("iam"), ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-ch-").lower()[:63]
    # us-east-1 is S3's default Region and takes no LocationConstraint
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role, policy = ctx.unique_name("sim2real-xsvc-ch-write-")[:64], "write-objects"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _remove_role(iam, role, policy), "NoSuchEntity"))
    partition = role_arn.split(":")[1]
    iam.put_role_policy(RoleName=role, PolicyName=policy, PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*"}]}))

    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-ch-api-"), description="sim2real content handling",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _remove_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="{name}")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="PUT",
                     authorizationType="AWS_IAM",
                     requestParameters={"method.request.path.name": True})
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="PUT", type="AWS",
        integrationHttpMethod="PUT", credentials=role_arn, contentHandling="CONVERT_TO_BINARY",
        uri=f"arn:{partition}:apigateway:{ctx.region}:s3:path/{bucket}/{{key}}",
        requestParameters={"integration.request.path.key": "method.request.path.name"})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="PUT", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="PUT",
                                   statusCode="200", selectionPattern="")

    got = _refused(lambda: apigw.update_integration(
        restApiId=api_id, resourceId=res, httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/contentHandling",
                          "value": "CONVERT_TO_JSON"}]))
    want = ("BadRequestException", "Invalid ContentHandlingType specified. Valid options are CONVERT_TO_BINARY,CONVERT_TO_TEXT")
    assert got == want, f"patching contentHandling to CONVERT_TO_JSON gave {got!r}, expected {want!r}"
    held = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod="PUT")
    assert held.get("contentHandling") == "CONVERT_TO_BINARY", (
        f"after the refused patch contentHandling reads {held.get('contentHandling')!r}")

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, stored = _put_until_stored(ctx, s3, f"{ctx.api_url(api_id, _STAGE)}/blob.bin",
                                       base64.b64encode(_RAW), bucket, "blob.bin")
    assert status == 200, f"the PUT through the stage answered {status!r}: {stored[:300]!r}"
    assert stored == _RAW, f"S3 holds {stored!r}, expected the base64-decoded bytes {_RAW!r}"

    apigw.update_integration(
        restApiId=api_id, resourceId=res, httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/contentHandling",
                          "value": "CONVERT_TO_TEXT"}])
    after = apigw.get_integration(restApiId=api_id, resourceId=res, httpMethod="PUT")
    assert after.get("contentHandling") == "CONVERT_TO_TEXT", (
        f"the legal patch left contentHandling at {after.get('contentHandling')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
