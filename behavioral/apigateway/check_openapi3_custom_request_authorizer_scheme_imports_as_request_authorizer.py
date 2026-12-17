"""openapi3-custom-request-authorizer-scheme-imports-as-request-authorizer."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openapi3-custom-request-authorizer-scheme-imports-as-request-authorizer"
GROUP = "import"
SERVICES = ["apigateway"]

_SCHEME = "items-gate"
_IDENTITY = "method.request.header.Authorization"

_HANDLER = """
def handler(event, context):
    token = (event.get("headers") or {}).get("Authorization") or ""
    effect = "Allow" if token.startswith("let-in-") else "Deny"
    return {
        "principalId": "caller-" + token,
        "policyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Action": "execute-api:Invoke", "Effect": effect,
                           "Resource": event["methodArn"]}],
        },
    }
"""

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _create_function(ctx, lam, name: str, role_arn: str) -> dict:
    """CreateFunction, retrying only while the new role is not yet assumable (IAM propagation)."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=5, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "assumed" not in err["Message"]:
                raise
            if (ctx.time_left() or 900.0) < 60:
                raise
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError("the function role never became assumable by Lambda")


def _wait_active(ctx, lam, name: str) -> None:
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 900.0) - 90))
    while True:
        state = lam.get_function_configuration(FunctionName=name)["State"]
        if state == "Active":
            return
        assert state == "Pending", f"function {name!r} reached state {state!r}, not Active"
        assert time.monotonic() < deadline, f"function {name!r} still {state!r} at the deadline"
        time.sleep(2)


def _definition(title: str, authorizer_uri: str) -> bytes:
    doc = {
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1.0"},
        "paths": {
            "/items": {
                "get": {
                    "security": [{_SCHEME: []}],
                    "responses": {"200": {"description": "listed"}},
                    "x-amazon-apigateway-integration": {
                        "type": "mock",
                        "requestTemplates": {"application/json": '{"statusCode": 200}'},
                        "responses": {"default": {"statusCode": "200"}},
                    },
                }
            }
        },
        "components": {
            "securitySchemes": {
                _SCHEME: {
                    "type": "apiKey",
                    "name": "Authorization",
                    "in": "header",
                    "x-amazon-apigateway-authtype": "custom",
                    "x-amazon-apigateway-authorizer": {
                        "type": "request",
                        "authorizerUri": authorizer_uri,
                        "identitySource": _IDENTITY,
                        "authorizerResultTtlInSeconds": 0,
                    },
                }
            }
        },
    }
    return json.dumps(doc).encode()


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An OpenAPI 3.0 custom security scheme of type request imports as one REQUEST authorizer
    named after the scheme, and the GET that names it is a CUSTOM method bound to that authorizer.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-authorizer.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-apigw-authz-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r}"
    )

    fn = ctx.unique_name("sim2real-behav-apigw-authz-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = _create_function(ctx, lam, fn, role_arn)["FunctionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:lambda:{ctx.region}:\d{{12}}:function:{re.escape(fn)}",
                        fn_arn), f"CreateFunction returned ARN {fn_arn!r}"
    _wait_active(ctx, lam, fn)

    partition = fn_arn.split(":")[1]
    uri = (f"arn:{partition}:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/"
           f"{fn_arn}/invocations")
    title = ctx.unique_name("sim2real-behav-apigw-authz-")
    api = ag.import_rest_api(body=_definition(title, uri), failOnWarnings=True)
    api_id = api["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"ImportRestApi returned id {api_id!r}"
    assert api["name"] == title, f"imported API is named {api['name']!r}, not the title {title!r}"

    items = ag.get_authorizers(restApiId=api_id)["items"]
    assert len(items) == 1, f"expected exactly one authorizer, got {items!r}"
    auth = items[0]
    assert re.fullmatch(r"[a-z0-9]{6}", auth["id"]), f"authorizer id was {auth['id']!r}"
    assert auth["name"] == _SCHEME, f"authorizer name {auth['name']!r}, expected {_SCHEME!r}"
    assert auth["type"] == "REQUEST", f"authorizer type {auth['type']!r}, expected 'REQUEST'"
    assert auth["identitySource"] == _IDENTITY, f"identitySource was {auth['identitySource']!r}"
    assert auth["authorizerUri"] == uri, f"authorizerUri was {auth['authorizerUri']!r}"
    assert auth.get("authorizerResultTtlInSeconds") == 0, (
        f"authorizerResultTtlInSeconds was {auth.get('authorizerResultTtlInSeconds')!r}, expected 0"
    )

    resources = ag.get_resources(restApiId=api_id)["items"]
    by_path = {r["path"]: r for r in resources}
    assert set(by_path) == {"/", "/items"}, f"imported resource paths were {sorted(by_path)!r}"
    method = ag.get_method(restApiId=api_id, resourceId=by_path["/items"]["id"], httpMethod="GET")
    assert method["authorizationType"] == "CUSTOM", (
        f"GET /items authorizationType was {method['authorizationType']!r}, expected 'CUSTOM'"
    )
    assert method.get("authorizerId") == auth["id"], (
        f"GET /items authorizerId was {method.get('authorizerId')!r}, not the imported authorizer"
    )

    # The imported authorizer calls the function it names: its principalId echoes the caller's header.
    lam.add_permission(
        FunctionName=fn, StatementId="apigateway-authorizer", Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:{partition}:execute-api:{ctx.region}:{ctx.account}:{api_id}/authorizers/{auth['id']}",
    )
    token = "let-in-" + ctx.unique_name("t")[-8:]
    tested = ag.test_invoke_authorizer(
        restApiId=api_id, authorizerId=auth["id"], headers={"Authorization": token},
    )
    assert tested.get("principalId") == "caller-" + token, (
        f"principalId was {tested.get('principalId')!r}, expected the function's 'caller-' + header"
    )
    statements = json.loads(tested["policy"])["Statement"]
    assert [s["Effect"] for s in statements] == ["Allow"], f"returned policy was {statements!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
