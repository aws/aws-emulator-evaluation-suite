"""s3-put-method-assumes-its-own-integration-role-and-is-rejected-until-switched."""
from __future__ import annotations

import json
import re
import time
import xml.etree.ElementTree as ET

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-put-method-assumes-its-own-integration-role-and-is-rejected-until-switched"
GROUP = "integrations"
SERVICES = ["apigateway", "s3"]

_STAGE = "v1"
_SEED_KEY = "seeded.txt"
_SEED = b"written straight to the bucket\n"
_PUT_KEY = "through-the-api.txt"
_PUT = b"written through the stage\n"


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


def _bucket(ctx, s3) -> str:
    """A private bucket the check owns, emptied and deleted at the end."""
    name = ctx.unique_name("sim2real-xsvc-s3role-")
    kwargs = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def empty_and_delete() -> None:
        for key in (_SEED_KEY, _PUT_KEY):
            s3.delete_object(Bucket=name, Key=key)
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _role(ctx, iam, prefix: str, action: str, bucket: str) -> str:
    """A role API Gateway assumes, allowed ``action`` on the bucket's objects and nothing else."""
    name = ctx.unique_name(prefix)
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "apigateway.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", (
        f"CreateRole returned an ARN of {len(arn)} characters, not this account's role ARN"
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="objects", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="objects"), "NoSuchEntity"
    ))
    return arn


def _method(ctx, apig, api_id: str, rid: str, verb: str, bucket: str, role_arn: str) -> None:
    """``verb`` on /{key}, an AWS integration with S3's object path under ``role_arn``."""
    apig.put_method(
        restApiId=api_id, resourceId=rid, httpMethod=verb, authorizationType="AWS_IAM",
        requestParameters={"method.request.path.key": True},
    )
    apig.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod=verb, type="AWS",
        integrationHttpMethod=verb,
        uri=f"arn:aws:apigateway:{ctx.region}:s3:path/{bucket}/{{object}}",
        credentials=role_arn,
        requestParameters={"integration.request.path.object": "method.request.path.key"},
    )
    for status, pattern in (("200", None), ("403", "403")):
        apig.put_method_response(restApiId=api_id, resourceId=rid, httpMethod=verb, statusCode=status)
        extra = {"selectionPattern": pattern} if pattern else {}
        apig.put_integration_response(
            restApiId=api_id, resourceId=rid, httpMethod=verb, statusCode=status, **extra
        )


def _keys(ctx) -> Credentials:
    """The key pair the run signs with, read from the tool environment the run hands out."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "the run's tool environment carries no key pair to sign with"
    return Credentials(key, secret, env.get("AWS_SESSION_TOKEN"))


def _call(ctx, verb: str, url: str, body: bytes = b"") -> tuple[int, bytes]:
    """(status, body) of one request to the stage, signed for execute-api."""
    headers = {"Content-Type": "text/plain"} if body else {}
    req = AWSRequest(method=verb, url=url, data=body, headers=headers)
    SigV4Auth(_keys(ctx), "execute-api", ctx.region).add_auth(req)
    resp = requests.request(
        verb, url, data=body, headers=dict(req.headers), timeout=30, verify=ctx.http_verify
    )
    return resp.status_code, resp.content


def _until(ctx, verb: str, url: str, want: int, body: bytes = b"") -> tuple[int, bytes]:
    """Repeats the request, at most 10 times with backoff, while the stage and roles settle."""
    delay = 1.0
    got = (0, b"")
    for _ in range(10):
        got = _call(ctx, verb, url, body)
        if got[0] == want:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"{verb} {url.rsplit('/', 1)[-1]} never answered {want}; last {got[0]}: {got[1][:300]!r}")


def _missing(s3, bucket: str, key: str) -> str:
    """HeadObject's status code for ``key``; raises if the object exists."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError(f"{key!r} exists in the bucket")


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """Each S3 method of a REST API calls S3 as the role in its own integration credentials: a PUT
    whose role may only read is refused by S3 as that role and writes nothing, and the same PUT
    stores the object once its credentials name a role allowed to write.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integrating-api-with-aws-services-s3.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    apig = ctx.client("apigateway")

    bucket = _bucket(ctx, s3)
    s3.put_object(Bucket=bucket, Key=_SEED_KEY, Body=_SEED, ContentType="text/plain")
    reader = _role(ctx, iam, "sim2real-xsvc-s3get-", "s3:GetObject", bucket)
    writer = _role(ctx, iam, "sim2real-xsvc-s3put-", "s3:PutObject", bucket)

    api_id = apig.create_rest_api(
        name=ctx.unique_name("sim2real-xsvc-s3role-api-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: apig.delete_rest_api(restApiId=a), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"CreateRestApi returned an id of {len(api_id)} characters, not ten lowercase alphanumerics"
    )
    root = next(r["id"] for r in apig.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = apig.create_resource(restApiId=api_id, parentId=root, pathPart="{key}")["id"]
    _method(ctx, apig, api_id, rid, "GET", bucket, reader)
    _method(ctx, apig, api_id, rid, "PUT", bucket, reader)
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    status, got = _until(ctx, "GET", f"{base}/{_SEED_KEY}", 200)
    assert got == _SEED, f"GET through the reading role returned {got[:200]!r}, expected the seeded bytes"

    status, got = _call(ctx, "PUT", f"{base}/{_PUT_KEY}", _PUT)
    assert status == 403, f"PUT under the reading role answered {status}: {got[:300]!r}"
    error = ET.fromstring(got)
    code, message = error.findtext("Code"), error.findtext("Message") or ""
    session = re.fullmatch(r"User: arn:aws:sts::\d+:assumed-role/[^/]+/(\S+) is not .*", message)
    assert session, f"S3's refusal names no assumed-role session: {message[:300]!r}"
    reader_name = reader.rsplit("/", 1)[-1]
    expected = (
        f"User: arn:aws:sts::{ctx.account}:assumed-role/{reader_name}/{session.group(1)} is not "
        f"authorized to perform: s3:PutObject on resource: \"arn:aws:s3:::{bucket}/{_PUT_KEY}\" "
        f"because no identity-based policy allows the s3:PutObject action"
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"S3 refused the PUT with {code!r}: {message[:400]!r}"
    )
    gone = _missing(s3, bucket, _PUT_KEY)
    assert gone == "404", f"HeadObject on the refused key answered {gone!r}, expected 404"

    apig.update_integration(
        restApiId=api_id, resourceId=rid, httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/credentials", "value": writer}],
    )
    apig.create_deployment(restApiId=api_id, stageName=_STAGE)
    _until(ctx, "PUT", f"{base}/{_PUT_KEY}", 200, _PUT)
    stored = s3.get_object(Bucket=bucket, Key=_PUT_KEY)["Body"].read()
    assert stored == _PUT, f"the bucket holds {stored[:200]!r} under the key the stage wrote"

    status, got = _call(ctx, "GET", f"{base}/{_PUT_KEY}")
    assert (status, got) == (200, _PUT), f"GET of the written key answered {status}: {got[:200]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
