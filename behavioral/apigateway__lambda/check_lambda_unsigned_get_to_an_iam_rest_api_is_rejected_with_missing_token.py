"""lambda-unsigned-get-to-an-iam-rest-api-is-rejected-with-missing-token."""
from __future__ import annotations

import json
import time
import zipfile
from io import BytesIO

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-unsigned-get-to-an-iam-rest-api-is-rejected-with-missing-token"
GROUP = "in-function-http"
SERVICES = ["apigateway", "lambda"]

_TAGS = {"sim2real": CHECK}

# The caller signs with its runtime SDK's SigV4 signer and dials the URL with urllib.
_CALLER = r"""
import os
import urllib.error
import urllib.request

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest


def handler(event, context):
    headers = {}
    if event['sign']:
        creds = boto3.Session().get_credentials().get_frozen_credentials()
        request = AWSRequest(method='GET', url=event['url'])
        SigV4Auth(creds, event['service'], os.environ['AWS_REGION']).add_auth(request)
        headers = dict(request.headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(event['url'], headers=headers),
                                    timeout=20) as resp:
            status, body = resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        status, body = exc.code, exc.read().decode()
    if event['sign'] and status == 403:
        return {'propagating': True, 'status': status, 'body': body}
    return {'status': status, 'body': body}
"""


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An unsigned GET from a function to an AWS_IAM REST API stage at its execute-api address is
    refused with 403 Missing Authentication Token, while the signed GET is served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-access-control-iam.html
    """
    apigw = ctx.client("apigateway")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    reply = ctx.unique_name("pong-")
    api_id = _iam_mock_api(ctx, apigw, reply)
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    _, role_arn = _role(ctx, iam, "sim2real-iamapi-role-", [{
        "Effect": "Allow", "Action": "execute-api:Invoke",
        "Resource": f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/test/GET/ping"}])
    fn = _function(ctx, lam, "sim2real-iamapi-fn-", role_arn, "python3.13", "index.handler",
                   _zip({"index.py": _CALLER}))

    url = f"https://{api_id}.execute-api.{ctx.region}.amazonaws.com/test/ping"
    control = _invoke(ctx, lam, fn, {"url": url, "sign": True, "service": "execute-api"})
    assert (control["status"], json.loads(control["body"])) == (200, {"reply": reply}), (
        f"the signed GET answered {control!r}"
    )
    got = _invoke(ctx, lam, fn, {"url": url, "sign": False, "service": "execute-api"})
    assert (got["status"], json.loads(got["body"])) == (
        403, {"message": "Missing Authentication Token"}), (
        f"the unsigned GET answered {got!r}, expected 403 Missing Authentication Token"
    )


def _iam_mock_api(ctx, apigw, reply: str) -> str:
    """A REST API whose GET /ping needs SigV4 (AWS_IAM) and answers *reply* from a MOCK."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-iamapi-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags=_TAGS)["id"]
    ctx.on_cleanup(_retrying(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id),
                                       "NotFoundException")))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="ping")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps({"reply": reply})})
    apigw.create_deployment(restApiId=api_id, stageName="test")
    return api_id


def _retrying(undo):
    """Run a teardown, waiting out API Gateway's TooManyRequests on deletes."""

    def run_undo() -> None:
        deadline = time.monotonic() + 120.0
        while True:
            try:
                undo()
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "TooManyRequestsException":
                    raise
                if time.monotonic() >= deadline:
                    raise
                time.sleep(2.0)

    return run_undo
def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is one of *not_found*."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = None if ctx is None else ctx.time_left()
    return left is not None and left <= 6.0


def _role(ctx, iam, prefix: str, statements: list[dict]) -> tuple[str, str]:
    """A Lambda execution role holding only *statements*; no log writes, so no log group is left."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if statements:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": statements}))
        ctx.on_cleanup(_teardown(
            lambda: iam.delete_role_policy(RoleName=name, PolicyName="inline"), "NoSuchEntity"))
    return name, arn


def _zip(files: dict[str, bytes | str]) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, data in sorted(files.items()):
            zf.writestr(path, data)
    return buf.getvalue()


def _function(ctx, lam, prefix: str, role_arn: str, runtime: str, handler: str, code: bytes,
              **extra) -> str:
    """Create a function, retrying while its new role propagates, and wait until it is Active."""
    name = ctx.unique_name(prefix)
    deadline = time.monotonic() + _budget_s(ctx, 90.0)
    while True:
        try:
            lam.create_function(
                FunctionName=name, Runtime=runtime, Role=role_arn, Handler=handler,
                Code={"ZipFile": code}, Timeout=30, MemorySize=512, Tags=_TAGS, **extra,
            )
            break
        except ClientError as exc:
            propagating = (exc.response["Error"]["Code"] == "InvalidParameterValueException"
                           and "assumed" in str(exc))
            if not propagating or time.monotonic() > deadline:
                if propagating and _budget_spent(ctx):
                    raise TimeoutError("run budget ended while the role propagated") from exc
                raise
            time.sleep(2.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    timeout = _budget_s(ctx, 150.0)
    deadline = time.monotonic() + timeout
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return name
        assert conf["State"] == "Pending", f"function {name} became {conf['State']!r}: {conf!r}"
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name} was Pending")
            raise AssertionError(f"function {name} still Pending after {timeout:.0f}s")
        time.sleep(2.0)


def _invoke(ctx, lam, name: str, event: dict) -> dict:
    """Invoke and decode; a handler error fails the check with the runtime's error payload.

    Retries while a just-granted permission is still denied inside the function.
    """
    deadline = time.monotonic() + _budget_s(ctx, 60.0)
    while True:
        response = lam.invoke(FunctionName=name, Payload=json.dumps(event).encode())
        payload = json.loads(response["Payload"].read() or b"null")
        assert "FunctionError" not in response, (
            f"{name} raised {response['FunctionError']!r}: {payload!r}"
        )
        if not (isinstance(payload, dict) and payload.get("propagating")):
            return payload
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"run budget ended while {name}'s role was denied")
            raise AssertionError(f"{name}'s role was still denied: {payload!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
