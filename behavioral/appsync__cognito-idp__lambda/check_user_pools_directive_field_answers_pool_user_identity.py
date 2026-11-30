"""user-pools-directive-field-answers-pool-user-identity."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-pools-directive-field-answers-pool-user-identity"
GROUP = "auth-directives"
SERVICES = ["appsync", "cognito-idp", "lambda"]

SCHEMA = """schema { query: Query }
type Query {
  member: String @aws_cognito_user_pools
  plain: String
}
"""

# Grants any token that starts with "grant-"; refuses the rest.
GATEKEEPER = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    return {"isAuthorized": token.startswith("grant-"), "ttlOverride": 0}
"""

BLANK_REQUEST = '{"version": "2018-05-29", "payload": {}}'
REPLIES = {
    "member": '$util.toJson("${ctx.identity.username}|${ctx.identity.sub}")',
    "plain": '"plain"',
}

ASSUME_BY_LAMBDA = json.dumps(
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


def _bundle(code: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("gate.py", code)
    return buf.getvalue()


def _make_function(lam, name, role_arn):
    """Create the gatekeeper function, retrying only while the role is not yet assumable."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="gate.handler",
                Role=role_arn,
                Code={"ZipFile": _bundle(GATEKEEPER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off before retrying.
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _call(ctx, url, query, authorization):
    """POST ``query`` with the given Authorization header -> (status, parsed body)."""
    resp = requests.post(
        url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json", "Authorization": authorization},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _poll(read, ok, label, *, budget_s=180.0):
    """Call ``read()`` until ``ok`` holds; raise with the last result at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        result = read()
        if ok(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {result!r}")
        time.sleep(2)


def _errors(body):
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
    """A field marked @aws_cognito_user_pools answers a pool user's ID token with that user's
    username and sub; the unmarked field refuses that token and the marked one a Lambda caller.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    role_name = ctx.unique_name("sim2real-upldir-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=ASSUME_BY_LAMBDA,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-upldir-")
    fn_arn = _make_function(lam, fn_name, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda f=fn_name: lam.delete_function(FunctionName=f), "ResourceNotFoundException"
        )
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-upldir-"),
        UserPoolTags={"sim2real": CHECK},
        DeletionProtection="INACTIVE",
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-upldir-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-member-")
    password = f"Pw1!{username}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    sub = {a["Name"]: a["Value"] for a in attrs}["sub"]
    id_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-upldir-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[
            {
                "authenticationType": "AMAZON_COGNITO_USER_POOLS",
                "userPoolConfig": {"userPoolId": pool_id, "awsRegion": ctx.region},
            },
            {
                "authenticationType": "AWS_LAMBDA",
                "lambdaAuthorizerConfig": {
                    "authorizerUri": fn_arn,
                    "authorizerResultTtlInSeconds": 0,
                },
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
        StatementId="appsync-gatekeeper",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["arn"],
        SourceAccount=ctx.account,
    )

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _poll(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] not in ("PROCESSING", "NOT_APPLICABLE"),
        "schema creation",
    )
    assert state["status"] == "SUCCESS", f"schema creation ended {state!r}"
    appsync.create_data_source(apiId=api_id, name="identity_source", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="identity_source"),
            "NotFoundException",
        )
    )
    for field, reply in REPLIES.items():
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName="identity_source",
            requestMappingTemplate=BLANK_REQUEST,
            responseMappingTemplate=reply,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
                "NotFoundException",
            )
        )

    status, body = _poll(
        lambda: _call(ctx, url, "query { member }", id_token),
        lambda r: r[0] == 200 and "data" in r[1],
        "a user-pool read of the @aws_cognito_user_pools field",
    )
    assert body == {"data": {"member": f"{username}|{sub}"}}, (
        f"the @aws_cognito_user_pools field answered {body!r}, expected the user's name and sub"
    )

    status, body = _call(ctx, url, "query { plain }", id_token)
    assert (status, body.get("data")) == (200, {"plain": None}), (
        f"the unmarked IAM-default field answered the pool token HTTP {status}: {body!r}"
    )
    assert _errors(body) == [
        ("Unauthorized", "Not Authorized to access plain on type Query", ["plain"])
    ], f"the unmarked field refused the pool token as {_errors(body)!r}"

    grant = f"grant-{ctx.unique_name('g')}"
    status, body = _poll(
        lambda: _call(ctx, url, "query { member }", grant),
        lambda r: r[0] == 200 and "errors" in r[1],
        "a Lambda-authorized read of the @aws_cognito_user_pools field",
    )
    assert body.get("data") == {"member": None}, f"a Lambda caller read member as {body!r}"
    assert _errors(body) == [
        ("Unauthorized", "Not Authorized to access member on type Query", ["member"])
    ], f"the user-pool field refused the Lambda caller as {_errors(body)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
