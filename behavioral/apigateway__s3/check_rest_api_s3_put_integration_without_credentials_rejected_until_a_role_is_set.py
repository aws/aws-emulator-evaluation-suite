"""rest-api-s3-put-integration-without-credentials-rejected-until-a-role-is-set."""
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

CHECK = "rest-api-s3-put-integration-without-credentials-rejected-until-a-role-is-set"
GROUP = "integration-credentials"
SERVICES = ["apigateway", "s3"]

_TAG = {"sim2real": "apigw-s3-credentials"}
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "apigateway.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-cred-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, name), "NoSuchBucket"))
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _TAG.items()]}
    )
    return name


def _role(ctx, iam, bucket: str) -> str:
    """A role API Gateway may assume, allowed to put and get objects in ``bucket`` only."""
    name = ctx.unique_name("sim2real-xsvc-cred-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": k, "Value": v} for k, v in _TAG.items()],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject"],
            "Resource": f"arn:aws:s3:::{bucket}/*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="objects", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="objects"), "NoSuchEntity"
    ))
    return arn


def _put_resource(ag, api_id: str, parent: str, part: str) -> str:
    """``PUT /{part}/{key}``, IAM-authorized, mapping the ``key`` path parameter."""
    folder = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    leaf = ag.create_resource(restApiId=api_id, parentId=folder, pathPart="{key}")["id"]
    ag.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod="PUT", authorizationType="AWS_IAM",
        requestParameters={"method.request.path.key": True},
    )
    return leaf


def _integration(api_id: str, leaf: str, part: str, bucket: str, region: str) -> dict:
    """The S3 PutObject AWS integration request for ``PUT /{part}/{key}``, without credentials."""
    return {
        "restApiId": api_id, "resourceId": leaf, "httpMethod": "PUT", "type": "AWS",
        "integrationHttpMethod": "PUT",
        "uri": f"arn:aws:apigateway:{region}:s3:path/{bucket}/{part}/{{key}}",
        "requestParameters": {"integration.request.path.key": "method.request.path.key"},
    }


def _responses(ag, api_id: str, leaf: str) -> None:
    """A 200 for S3's success and a 403 for its refusal."""
    for status, pattern in (("200", None), ("403", "403")):
        ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="PUT", statusCode=status)
        response = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "PUT", "statusCode": status}
        if pattern:
            response["selectionPattern"] = pattern
        ag.put_integration_response(**response)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_put(ctx, url: str, body: bytes) -> tuple[int, str]:
    """``(status, body)`` of a SigV4-signed PUT of ``body`` to the stage URL ``url``."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="PUT", url=url, data=body, headers={"Content-Type": "text/plain"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    http_req = urllib.request.Request(url, data=body, method="PUT", headers=dict(req.headers))
    try:
        with urllib.request.urlopen(http_req, timeout=30, context=_tls(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def _put_until_served(ctx, url: str, body: bytes) -> tuple[int, str]:
    """The first answer that is not the stage's 403 for a deployment or role still settling."""
    deadline = time.monotonic() + min(90.0, max(5.0, (ctx.time_left() or 90.0) - 60.0))
    while True:
        status, text = _signed_put(ctx, url, body)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


def _object_status(s3, bucket: str, key: str) -> str:
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "present"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PutIntegration refuses an S3 PutObject AWS integration with no credentials role and stores
    none, while its twin with a role writes through the stage; with the role set the PUT lands.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ag = ctx.client("apigateway")

    bucket = _bucket(ctx, s3)
    role_arn = _role(ctx, iam, bucket)

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-cred-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAG,
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    held = _put_resource(ag, api_id, root, "held")
    ag.put_integration(**_integration(api_id, held, "held", bucket, ctx.region), credentials=role_arn)
    _responses(ag, api_id, held)
    ag.create_deployment(restApiId=api_id, stageName="v1")
    base = ctx.api_url(api_id, "v1")

    held_body = b"written through the role"
    status, text = _put_until_served(ctx, f"{base}/held/one.txt", held_body)
    assert status == 200, f"PUT /held/one.txt answered {status}: {text[:300]!r}"
    got = s3.get_object(Bucket=bucket, Key="held/one.txt")["Body"].read()
    assert got == held_body, f"held/one.txt holds {got!r}, expected {held_body!r}"

    bare = _put_resource(ag, api_id, root, "bare")
    request = _integration(api_id, bare, "bare", bucket, ctx.region)
    got = _refusal(lambda: ag.put_integration(**request))
    assert got == ("BadRequestException", "Role ARN must be specified for AWS integrations"), (
        f"an S3 AWS integration with no credentials was answered {got!r}"
    )
    got = _refusal(lambda: ag.get_integration(restApiId=api_id, resourceId=bare, httpMethod="PUT"))
    assert got == ("NotFoundException", "Invalid Integration identifier specified"), (
        f"reading the refused integration back was answered {got!r}"
    )
    assert _object_status(s3, bucket, "bare/one.txt") == "404", "bare/one.txt exists before any write"

    ag.put_integration(**request, credentials=role_arn)
    stored = ag.get_integration(restApiId=api_id, resourceId=bare, httpMethod="PUT")
    assert stored.get("credentials") == role_arn, (
        f"the integration stores credentials of shape {type(stored.get('credentials')).__name__}"
    )
    _responses(ag, api_id, bare)
    ag.create_deployment(restApiId=api_id, stageName="v1")
    bare_body = b"written once a role is set"
    status, text = _put_until_served(ctx, f"{base}/bare/one.txt", bare_body)
    assert status == 200, f"PUT /bare/one.txt after the role was set answered {status}: {text[:300]!r}"
    got_body = s3.get_object(Bucket=bucket, Key="bare/one.txt")["Body"].read()
    assert got_body == bare_body, f"bare/one.txt holds {got_body!r}, expected {bare_body!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
