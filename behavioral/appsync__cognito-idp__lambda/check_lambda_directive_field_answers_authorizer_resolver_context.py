"""lambda-directive-field-answers-authorizer-resolver-context."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lambda-directive-field-answers-authorizer-resolver-context"
GROUP = "auth-directives"
SERVICES = ["appsync", "cognito-idp", "lambda"]

SCHEMA = """schema { query: Query }
type Query {
  badge: String @aws_lambda
  plain: String
}
"""

# A token "pass-<holder>" is admitted and <holder> reaches resolvers; every other token is refused.
AUTHORIZER = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    if token.startswith("pass-"):
        return {"isAuthorized": True, "resolverContext": {"holder": token[5:]}, "ttlOverride": 0}
    return {"isAuthorized": False, "ttlOverride": 0}
"""

EMPTY_REQUEST = '{"version": "2018-05-29", "payload": {}}'
FIELD_RESPONSES = {
    "badge": "$util.toJson($ctx.identity.resolverContext.holder)",
    "plain": '"plain"',
}

LAMBDA_TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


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


def _zip(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", source)
    return buf.getvalue()


def _create_function(lam, name, role_arn):
    """Create the authorizer, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="index.handler",
                Role=role_arn,
                Code={"ZipFile": _zip(AUTHORIZER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off before the retry.
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _ask(ctx, url, query, token):
    """POST ``query`` with ``Authorization: token`` -> (status, parsed body)."""
    resp = requests.post(
        url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json", "Authorization": token},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _wait(read, ok, label, *, budget_s=180.0):
    """Read until ``ok`` holds, raising with the last answer when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {answer!r}")
        time.sleep(2)


def _refusals(body):
    return [(e.get("errorType"), e.get("message"), e.get("path")) for e in body.get("errors") or []]


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A field marked @aws_lambda answers a Lambda-authorized caller with the resolverContext its
    authorizer derived from the token; a user-pool token is refused there, a denied token gets 401.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    role_name = ctx.unique_name("sim2real-lamdir-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-lamdir-")
    fn_arn = _create_function(lam, fn_name, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda f=fn_name: lam.delete_function(FunctionName=f), "ResourceNotFoundException"
        )
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-lamdir-"),
        UserPoolTags={"sim2real": CHECK},
        DeletionProtection="INACTIVE",
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-lamdir-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-visitor-")
    secret = f"Qq7%{user}"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    pool_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )["AuthenticationResult"]["IdToken"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-lamdir-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[
            {
                "authenticationType": "AWS_LAMBDA",
                "lambdaAuthorizerConfig": {
                    "authorizerUri": fn_arn,
                    "authorizerResultTtlInSeconds": 0,
                },
            },
            {
                "authenticationType": "AMAZON_COGNITO_USER_POOLS",
                "userPoolConfig": {"userPoolId": pool_id, "awsRegion": ctx.region},
            },
        ],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(
        _teardown(lambda a=api_id: appsync.delete_graphql_api(apiId=a), "NotFoundException")
    )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])
    lam.add_permission(
        FunctionName=fn_name,
        StatementId="appsync-authorizer",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["arn"],
        SourceAccount=ctx.account,
    )

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] not in ("PROCESSING", "NOT_APPLICABLE"),
        "schema creation",
    )
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="local_source", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="local_source"),
            "NotFoundException",
        )
    )
    for field, response in FIELD_RESPONSES.items():
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName="local_source",
            requestMappingTemplate=EMPTY_REQUEST,
            responseMappingTemplate=response,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
                "NotFoundException",
            )
        )

    holder = ctx.unique_name("h")
    token = f"pass-{holder}"
    status, body = _wait(
        lambda: _ask(ctx, url, "query { badge }", token),
        lambda r: r[0] == 200 and "data" in r[1],
        "a Lambda-authorized read of the @aws_lambda field",
    )
    assert body == {"data": {"badge": holder}}, (
        f"the @aws_lambda field answered {body!r}, expected the authorizer's holder"
    )

    status, body = _ask(ctx, url, "query { plain }", token)
    assert (status, body.get("data")) == (200, {"plain": None}), (
        f"the unmarked IAM-default field answered the Lambda caller HTTP {status}: {body!r}"
    )
    assert _refusals(body) == [
        ("Unauthorized", "Not Authorized to access plain on type Query", ["plain"])
    ], f"the unmarked field refused the Lambda caller as {_refusals(body)!r}"

    status, body = _wait(
        lambda: _ask(ctx, url, "query { badge }", pool_token),
        lambda r: r[0] == 200 and "errors" in r[1],
        "a user-pool read of the @aws_lambda field",
    )
    assert body.get("data") == {"badge": None}, f"a user-pool token read badge as {body!r}"
    assert _refusals(body) == [
        ("Unauthorized", "Not Authorized to access badge on type Query", ["badge"])
    ], f"the @aws_lambda field refused the user-pool token as {_refusals(body)!r}"

    status, body = _ask(ctx, url, "query { badge }", f"stop-{holder}")
    got = (status, [(e.get("errorType"), e.get("message")) for e in body.get("errors") or []])
    assert got == (401, [("UnauthorizedException", "You are not authorized to make this call.")]), (
        f"a token the authorizer refuses was answered {got!r}: {body!r}"
    )
    assert body.get("data") is None, f"a refused token still carried data {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
