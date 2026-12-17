"""imported-never-passthrough-lambda-integration-rejects-unmapped-content-type."""
from __future__ import annotations

import io
import json
import ssl
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-never-passthrough-lambda-integration-rejects-unmapped-content-type"
GROUP = "passthrough-behavior"
SERVICES = ["apigateway", "lambda"]

_LABEL = {"sim2real": CHECK}
_STAGE = "v1"
_TEMPLATE = '{"nonce": $input.json(\'$.nonce\'), "via": "template"}'
_SOURCE = """
def handler(event, context):
    return {"event": event}
"""


def _document(title: str, invoke_uri: str) -> dict:
    """An OpenAPI 3 API whose two SigV4 POST methods differ only in passthroughBehavior."""
    def method(passthrough: str) -> dict:
        return {
            "security": [{"sigv4": []}],
            "responses": {"200": {"description": "the function result"}},
            "x-amazon-apigateway-integration": {
                "type": "aws", "httpMethod": "POST", "uri": invoke_uri,
                "passthroughBehavior": passthrough,
                "requestTemplates": {"application/json": _TEMPLATE},
                "responses": {"default": {"statusCode": "200"}},
            },
        }
    return {
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1"},
        "paths": {"/strict": {"post": method("never")}, "/lax": {"post": method("when_no_match")}},
        "components": {"securitySchemes": {"sigv4": {
            "type": "apiKey", "name": "Authorization", "in": "header",
            "x-amazon-apigateway-authtype": "awsSigv4"}}},
    }


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An imported Lambda integration with passthroughBehavior never answers 415 to a content type
    it has no template for, while a when_no_match twin passes the same body to the function.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-integration.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    fn_name, fn_arn = _python_function(ctx, lam, _lambda_role(ctx, iam), _SOURCE)
    partition = fn_arn.split(":")[1]
    invoke_uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
                  f"{fn_arn}/invocations")

    doc = _document(ctx.unique_name("sim2real-xsvc-passthru-"), invoke_uri)
    api_id = ag.import_rest_api(body=json.dumps(doc).encode(), failOnWarnings=True,
                                parameters={"endpointConfigurationTypes": "REGIONAL"})["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    ag.tag_resource(resourceArn=f"arn:{partition}:apigateway:{ctx.region}::/restapis/{api_id}",
                    tags=_LABEL)
    ids = {r["path"]: r["id"] for r in _all_resources(ag, api_id)}
    stored = {}
    for path in ("/strict", "/lax"):
        method = ag.get_method(restApiId=api_id, resourceId=ids[path], httpMethod="POST")
        assert method["authorizationType"] == "AWS_IAM", (
            f"{path} imported with authorization {method['authorizationType']!r}, not AWS_IAM")
        stored[path] = method["methodIntegration"]["passthroughBehavior"]
    assert stored == {"/strict": "NEVER", "/lax": "WHEN_NO_MATCH"}, (
        f"the imported lowercase passthrough values were stored as {stored!r}")

    lam.add_permission(FunctionName=fn_name, StatementId="gateway-posts",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:"
                                 f"{api_id}/*/POST/*")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE).rstrip("/")

    mapped = uuid.uuid4().hex
    status, _, raw = _await(ctx, lambda: _sigv4_call(
        ctx, "POST", f"{base}/strict", json.dumps({"nonce": mapped}).encode(), "application/json"),
        lambda r: r[0] == 200)
    assert json.loads(raw) == {"event": {"nonce": mapped, "via": "template"}}, (
        f"the mapped application/json request returned {status} {raw[:300]!r}")

    plain = json.dumps({"nonce": uuid.uuid4().hex}).encode()
    refused = _sigv4_call(ctx, "POST", f"{base}/strict", plain, "text/plain")
    assert (refused[0], json.loads(refused[2])) == (415, {"message": "Unsupported Media Type"}), (
        f"NEVER with no text/plain template answered {refused[0]} {refused[2][:300]!r}")

    status, _, raw = _await(ctx, lambda: _sigv4_call(ctx, "POST", f"{base}/lax", plain,
                                                     "text/plain"), lambda r: r[0] == 200)
    assert json.loads(raw) == {"event": json.loads(plain)}, (
        f"WHEN_NO_MATCH passed the text/plain body on as {status} {raw[:300]!r}")

    # Adding a text/plain template and redeploying admits the identical request.
    ag.update_integration(restApiId=api_id, resourceId=ids["/strict"], httpMethod="POST",
                          patchOperations=[{"op": "add", "path": "/requestTemplates/text~1plain",
                                            "value": _TEMPLATE}])
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    status, _, raw = _await(ctx, lambda: _sigv4_call(ctx, "POST", f"{base}/strict", plain,
                                                     "text/plain"), lambda r: r[0] == 200)
    assert json.loads(raw) == {"event": {**json.loads(plain), "via": "template"}}, (
        f"after the text/plain template was added the request returned {status} {raw[:300]!r}")


def _quiet(undo, *absent: str):
    """A teardown step: only the resource's own not-found codes mean it is already gone."""
    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise
    return step


def _limit(ctx, cap_s: float) -> float:
    """A wait's bound: ``cap_s`` or what the runner has left less a margin, whichever is less."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _lambda_role(ctx, iam) -> str:
    """An execution role Lambda may assume, with no permissions: the function writes no logs."""
    name = ctx.unique_name("sim2real-xsvc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_quiet(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


def _python_function(ctx, lam, role_arn: str, source: str) -> tuple[str, str]:
    """A python3.13 function from ``source``; returns (name, ARN) once it is Active."""
    name = ctx.unique_name("sim2real-xsvc-fn-")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", source)
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.13", Role=role_arn,
                                      Handler="main.handler", Code={"ZipFile": archive.getvalue()},
                                      Timeout=15, MemorySize=256, Tags=_LABEL)["FunctionArn"]
            break
        except ClientError as exc:
            # Lambda cannot assume a role IAM has not finished propagating.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_quiet(lambda: lam.delete_function(FunctionName=name),
                          "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_api(ag, api_id: str) -> None:
    """Delete the REST API; DeleteRestApi is rate limited per account, so that refusal waits."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(4.0 * 2 ** attempt, 30.0))


def _all_resources(ag, api_id: str) -> list:
    pages = ag.get_paginator("get_resources").paginate(restApiId=api_id)
    return [item for page in pages for item in page["items"]]


def _tls(ctx) -> ssl.SSLContext:
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _sigv4_call(ctx, method: str, url: str, body: bytes | None = None,
                content_type: str | None = None) -> tuple:
    """One execute-api request signed with the run's keys; (status, headers, body bytes)."""
    env = ctx.subprocess_env()
    key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert key and secret, "no signing keys are available for the execute-api request"
    headers = {"Content-Type": content_type} if content_type else {}
    signed = AWSRequest(method=method, url=url, data=body or b"", headers=headers)
    SigV4Auth(Credentials(key, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    request = urllib.request.Request(url, data=body, method=method,
                                     headers=dict(signed.headers.items()))
    try:
        with urllib.request.urlopen(request, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def _await(ctx, probe, ready, cap_s: float = 150.0):
    """Repeat ``probe`` until ``ready`` holds of its answer: a new stage and grant land late."""
    deadline = time.monotonic() + _limit(ctx, cap_s)
    while True:
        got = probe()
        if ready(got):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"the stage never reached the expected answer; last {got!r}")
        time.sleep(2.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
