"""openapi-import-lambda-proxy-post-integration-serves-signed-get."""
from __future__ import annotations

import io
import json
import time
import urllib.error
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openapi-import-lambda-proxy-post-integration-serves-signed-get"
GROUP = "import-export"
SERVICES = ["apigateway", "lambda"]

_STAGE = "live"
_LOG_WRITE_POLICY = "log-write"


def _log_write_policy(ctx, role_arn: str) -> str:
    """The log writes a Lambda function makes, in the check's own account and Region."""
    partition = role_arn.split(":")[1]
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
            "Resource": f"arn:{partition}:logs:{ctx.region}:{ctx.account}:*",
        }],
    })
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_SOURCE = '''
import json


def handler(event, context):
    ctx = event.get("requestContext") or {}
    reply = {
        "seenMethod": event.get("httpMethod"),
        "seenResource": event.get("resource"),
        "seenParams": event.get("pathParameters"),
        "seenNonce": {k.lower(): v for k, v in (event.get("headers") or {}).items()}.get(
            "x-trace-nonce"),
        "seenAccount": (ctx.get("identity") or {}).get("accountId"),
    }
    return {"statusCode": 200, "headers": {"Content-Type": "application/json"},
            "body": json.dumps(reply)}
'''


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:e2e", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """An OpenAPI import whose aws_proxy integration names a Lambda function with httpMethod POST
    stores a POST integration under a GET method, and a SigV4-signed GET at the stage reaches the
    function with the client's own verb, path parameter, header and caller account.
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-xsvc-oai-")
    fn_arn = _function(ctx, lam, iam, logs, fn_name)

    uri = (f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}"
           "/invocations")
    spec = {
        "openapi": "3.0.1",
        "info": {"title": ctx.unique_name("sim2real-xsvc-oai-api-"), "version": "1.0"},
        "paths": {"/orders/{orderId}": {"get": {
            "parameters": [{"name": "orderId", "in": "path", "required": True,
                            "schema": {"type": "string"}}],
            "security": [{"sigv4": []}],
            "responses": {"200": {"description": "the function's answer"}},
            "x-amazon-apigateway-integration": {
                "type": "aws_proxy", "httpMethod": "POST", "uri": uri,
                "passthroughBehavior": "when_no_match"},
        }}},
        "components": {"securitySchemes": {"sigv4": {
            "type": "apiKey", "name": "Authorization", "in": "header",
            "x-amazon-apigateway-authtype": "awsSigv4"}}},
    }
    api = ag.import_rest_api(body=json.dumps(spec).encode(), failOnWarnings=True,
                             parameters={"endpointConfigurationTypes": "REGIONAL"})
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    ag.tag_resource(resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
                    tags={"sim2real": CHECK})
    assert api.get("endpointConfiguration", {}).get("types") == ["REGIONAL"], (
        f"imported API endpoint types were {api.get('endpointConfiguration')!r}"
    )

    res = next((r for r in _resources(ag, api_id) if r["path"] == "/orders/{orderId}"), None)
    assert res is not None, f"no /orders/{{orderId}} resource: {[r['path'] for r in _resources(ag, api_id)]!r}"
    method = ag.get_method(restApiId=api_id, resourceId=res["id"], httpMethod="GET")
    assert method["authorizationType"] == "AWS_IAM", (
        f"the awsSigv4 security scheme imported as {method['authorizationType']!r}, not AWS_IAM"
    )
    integ = ag.get_integration(restApiId=api_id, resourceId=res["id"], httpMethod="GET")
    got = (integ.get("type"), integ.get("httpMethod"), integ.get("uri"))
    assert got == ("AWS_PROXY", "POST", uri), (
        f"imported integration (type, httpMethod, uri) was {got!r}, expected AWS_PROXY POST to the function"
    )

    lam.add_permission(FunctionName=fn_name, StatementId="apigw-invoke",
                       Action="lambda:InvokeFunction", Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    nonce = uuid.uuid4().hex
    url = f"{ctx.rest_api_url(api_id, _STAGE).rstrip('/')}/orders/ord-417"
    status, text = _until_served(ctx, "GET", url, {"X-Trace-Nonce": nonce})
    assert status == 200, f"signed GET answered {status}: {text[:300]!r}"
    seen = json.loads(text)
    want = {"seenMethod": "GET", "seenResource": "/orders/{orderId}",
            "seenParams": {"orderId": "ord-417"}, "seenNonce": nonce, "seenAccount": ctx.account}
    for key, value in want.items():
        assert seen.get(key) == value, f"the function saw {key}={seen.get(key)!r}, expected {value!r}"


def _teardown(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return go


def _reap_logs(logs, group: str, budget_s: float = 120.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline, clean = time.monotonic() + budget_s, 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=group),
                      "ResourceNotFoundException")()
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(4)


def _function(ctx, lam, iam, logs, name: str) -> str:
    """A python3.12 function from inline source under its own execution role; returns its ARN."""
    role = iam.create_role(RoleName=name, AssumeRolePolicyDocument=_TRUST,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY,
                        PolicyDocument=_log_write_policy(ctx, role))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName=_LOG_WRITE_POLICY),
        "NoSuchEntity"))
    ctx.on_cleanup(lambda: _reap_logs(logs, f"/aws/lambda/{name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("app.py", _SOURCE)
    for attempt in range(10):
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role,
                                      Handler="app.handler", Code={"ZipFile": buf.getvalue()},
                                      Timeout=10, Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM has propagated it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 45})
    return arn


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account, so only that refusal is retried, with backoff."""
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
        time.sleep(min(5 * 2 ** attempt, 30))


def _resources(ag, api_id: str) -> list:
    pages = ag.get_paginator("get_resources").paginate(restApiId=api_id)
    return [r for page in pages for r in page["items"]]


def _signed(ctx, method: str, url: str, headers: dict) -> tuple:
    """One SigV4 (execute-api) request; returns (status, body text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), "no signing keys"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    prepared = AWSRequest(method=method, url=url, headers=dict(headers))
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(prepared)
    req = urllib.request.Request(url, method=method, headers=dict(prepared.headers.items()))
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _tls(ctx):
    import ssl

    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _until_served(ctx, method: str, url: str, headers: dict, budget_s: float = 150.0) -> tuple:
    """Repeat the call until the new deployment and the invoke permission answer 200."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _signed(ctx, method, url, headers)
        if status == 200 or time.monotonic() > deadline:
            return status, text
        time.sleep(3)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
