"""openapi3-request-authorizer-ttl-past-3600-rejected-while-3600-imports."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openapi3-request-authorizer-ttl-past-3600-rejected-while-3600-imports"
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


def _definition(title: str, authorizer_uri: str, ttl: int) -> bytes:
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
                        "authorizerResultTtlInSeconds": ttl,
                    },
                }
            }
        },
    }
    return json.dumps(doc).encode()


_EXPECTED_MESSAGE = (
    "Errors found during import:\n"
    f"\tUnable to create authorizer '{_SCHEME}': Authorizer result TTL outside allowable range. "
    "TTL must be between 0 and 3600 seconds.\n"
    "\tUnable to put method 'GET' on resource at path '/items': Invalid authorizer ID specified. "
    "Setting the authorization type to CUSTOM or COGNITO_USER_POOLS requires a valid authorizer."
)


def _import_refusal(ctx, ag, body: bytes) -> tuple:
    """(Error.Code, Error.Message) of a refused import; an accepted one is deleted, then fails."""
    try:
        api = ag.import_rest_api(body=body, failOnWarnings=True)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api["id"]), "NotFoundException"))
    raise AssertionError(f"the import was accepted as API {api.get('name')!r} with "
                         f"warnings {api.get('warnings')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A request authorizer scheme caching results for 3601 seconds fails the whole OpenAPI import
    and leaves no API behind, while the same document at the 3600-second maximum imports.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-swagger-extensions-authorizer.html
    """
    ag = ctx.client("apigateway")
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-behav-apigw-ttl-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::\d{{12}}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r}"
    )

    fn = ctx.unique_name("sim2real-behav-apigw-ttl-")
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

    refused_title = ctx.unique_name("sim2real-behav-apigw-ttl-")
    code, message = _import_refusal(ctx, ag, _definition(refused_title, uri, 3601))
    assert code == "BadRequestException", f"a 3601-second TTL import gave {code!r}: {message!r}"
    assert message == _EXPECTED_MESSAGE, f"a 3601-second TTL import said {message!r}"
    names = {api["name"] for page in ag.get_paginator("get_rest_apis").paginate()
             for api in page["items"]}
    assert refused_title not in names, "the refused import still left a REST API with its title"

    title = ctx.unique_name("sim2real-behav-apigw-ttl-")
    api_id = ag.import_rest_api(body=_definition(title, uri, 3600), failOnWarnings=True)["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"ImportRestApi returned id {api_id!r}"
    items = ag.get_authorizers(restApiId=api_id)["items"]
    assert [(a["name"], a["type"], a.get("authorizerResultTtlInSeconds")) for a in items] == [
        (_SCHEME, "REQUEST", 3600)
    ], f"the 3600-second import holds authorizers {items!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
