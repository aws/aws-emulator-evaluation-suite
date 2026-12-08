"""imported-authorizer-extension-wires-methods-and-refuses-missing-and-denied-callers."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-authorizer-extension-wires-methods-and-refuses-missing-and-denied-callers"
GROUP = "authorizers"
SERVICES = ["apigateway", "lambda"]

_AUTHORIZER = '''
def handler(event, context):
    if event.get("type") == "TOKEN":
        presented, who = event.get("authorizationToken"), "token-caller"
    else:
        presented, who = (event.get("headers") or {}).get("x-key"), "request-caller"
    effect = "Allow" if presented == "let-me-in" else "Deny"
    return {
        "principalId": who,
        "policyDocument": {"Version": "2012-10-17", "Statement": [
            {"Action": "execute-api:Invoke", "Effect": effect, "Resource": event["methodArn"]}]},
    }
'''
_UNAUTHORIZED = '{"message":"Unauthorized"}'
_DENIED = '{"Message":"User is not authorized to access this resource with an explicit deny in an identity-based policy"}'


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Imported x-amazon-apigateway-authorizer TOKEN and REQUEST schemes become authorizers on their
    methods: an allowed caller is served, a missing identity gets 401 and a denied one 403.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-authorizer.html
    """
    ag, lam = ctx.client("apigateway"), ctx.client("lambda")
    fn_arn = _authorizer_function(ctx)
    uri = f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"
    doc = {
        "swagger": "2.0",
        "info": {"title": ctx.unique_name("sim2real-authimp-"), "version": "1"},
        "securityDefinitions": {
            "tok": {"type": "apiKey", "name": "Authorization", "in": "header",
                    "x-amazon-apigateway-authtype": "custom",
                    "x-amazon-apigateway-authorizer": {"type": "token", "authorizerUri": uri,
                                                       "authorizerResultTtlInSeconds": 0}},
            "req": {"type": "apiKey", "name": "x-key", "in": "header",
                    "x-amazon-apigateway-authtype": "custom",
                    "x-amazon-apigateway-authorizer": {"type": "request", "authorizerUri": uri,
                                                       "identitySource": "method.request.header.x-key",
                                                       "authorizerResultTtlInSeconds": 0}},
        },
        "paths": {"/tok": _guarded("tok"), "/req": _guarded("req")},
    }
    api_id = _retry(ag.import_rest_api, body=json.dumps(doc).encode(),
                    parameters={"endpointConfigurationTypes": "REGIONAL"})["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    _retry(ag.tag_resource, resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
           tags={"sim2real": CHECK})
    lam.add_permission(FunctionName=fn_arn, StatementId="apigw-authorizers", Action="lambda:InvokeFunction",
                       Principal="apigateway.amazonaws.com",
                       SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/*")

    authorizers = {a["name"]: a for a in ag.get_authorizers(restApiId=api_id)["items"]}
    shapes = {n: (a["type"], a.get("identitySource"), a.get("authorizerUri"), a.get("authorizerResultTtlInSeconds"))
              for n, a in authorizers.items()}
    assert shapes == {
        "tok": ("TOKEN", "method.request.header.Authorization", uri, 0),
        "req": ("REQUEST", "method.request.header.x-key", uri, 0),
    }, f"the imported authorizers read back as {shapes!r}"
    paths = {r["path"]: r["id"] for r in ag.get_resources(restApiId=api_id)["items"]}
    for path, name in (("/tok", "tok"), ("/req", "req")):
        m = ag.get_method(restApiId=api_id, resourceId=paths[path], httpMethod="GET")
        got = (m.get("authorizationType"), m.get("authorizerId"))
        assert got == ("CUSTOM", authorizers[name]["id"]), f"GET {path} is wired as {got!r}"

    _retry(ag.create_deployment, restApiId=api_id, stageName="live")
    base = ctx.rest_api_url(api_id, "live")
    served = _poll(ctx, f"{base}/tok", {"Authorization": "let-me-in"})
    assert served == (200, json.dumps({"caller": "token-caller"})), f"allowed token: {served!r}"
    got = _get(ctx, f"{base}/req", {"x-key": "let-me-in"})
    assert got == (200, json.dumps({"caller": "request-caller"})), f"allowed key: {got!r}"

    for path, header in (("/tok", "Authorization"), ("/req", "x-key")):
        got = _get(ctx, f"{base}{path}", {})
        assert got == (401, _UNAUTHORIZED), f"GET {path} without {header} answered {got!r}"
        got = _get(ctx, f"{base}{path}", {header: "wrong"})
        assert got == (403, _DENIED), f"GET {path} with a denied {header} answered {got!r}"
    again = _get(ctx, f"{base}/tok", {"Authorization": "let-me-in"})
    assert again == (200, json.dumps({"caller": "token-caller"})), f"allowed token after refusals: {again!r}"


def _guarded(scheme: str) -> dict:
    return {"get": {
        "security": [{scheme: []}],
        "produces": ["application/json"],
        "responses": {"200": {"description": "ok"}},
        "x-amazon-apigateway-integration": {
            "type": "mock",
            "requestTemplates": {"application/json": '{"statusCode": 200}'},
            "responses": {"default": {"statusCode": "200", "responseTemplates": {
                "application/json": '{"caller": "$context.authorizer.principalId"}'}}},
        },
    }}


def _authorizer_function(ctx) -> str:
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role_name = ctx.unique_name("sim2real-authimp-role-")
    trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                     "Principal": {"Service": "lambda.amazonaws.com"}}]}
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    # The role holds no permissions: the authorizer only computes a policy, and without log
    # permissions it creates no log group that could outlive the check.
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", _AUTHORIZER)
    name = ctx.unique_name("sim2real-authimp-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 60
    while True:
        try:
            arn = lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                      Handler="index.handler", Code={"ZipFile": buf.getvalue()},
                                      Tags={"sim2real": CHECK})["FunctionArn"]
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(2)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})
    return arn


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _retry(fn, **kw):
    """Call ``fn`` through the control plane's per-account request rate."""
    for attempt in range(8):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(8.0, 1.0 * (2 ** attempt)))
    raise AssertionError("unreachable")


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi admits one call per 30 s per account, so a throttle waits its turn."""
    deadline = time.monotonic() + 240
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _get(ctx, url: str, headers: dict):
    r = requests.get(url, headers=headers, timeout=30, verify=ctx.http_verify)
    return r.status_code, r.text


def _poll(ctx, url: str, headers: dict, budget_s: float = 180.0):
    """GET until the new stage and the authorizer's permission take effect (no 403/404/500)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            last = _get(ctx, url, headers)
            if last[0] not in (403, 404, 500):
                return last
        except requests.RequestException as exc:
            last = (None, repr(exc))
        if time.monotonic() > deadline:
            return last
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
