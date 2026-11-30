"""iam-directive-field-rejects-lambda-and-user-pool-callers."""
from __future__ import annotations

import io
import json
import time
import zipfile

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-directive-field-rejects-lambda-and-user-pool-callers"
GROUP = "auth-directives"
SERVICES = ["appsync", "cognito-idp", "lambda"]

SCHEMA = """schema { query: Query }
type Query {
  ledger: String @aws_iam
  badge: String @aws_lambda
  member: String @aws_cognito_user_pools
}
"""

# Admits "allow-<holder>" and hands <holder> to resolvers; any other token is refused.
AUTHORIZER = """def handler(event, context):
    token = event.get("authorizationToken") or ""
    if token.startswith("allow-"):
        return {"isAuthorized": True, "resolverContext": {"holder": token[6:]}, "ttlOverride": 0}
    return {"isAuthorized": False, "ttlOverride": 0}
"""

NO_PAYLOAD = '{"version": "2018-05-29", "payload": {}}'
RESPONSES = {
    "ledger": '"ledger-entry"',
    "badge": "$util.toJson($ctx.identity.resolverContext.holder)",
    "member": "$util.toJson($ctx.identity.username)",
}

TRUST = json.dumps(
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("auth.py", source)
    return buf.getvalue()


def _new_function(lam, name, role_arn):
    """Create the authorizer function; retry only while IAM has not yet propagated the role."""
    for attempt in range(10):
        try:
            return lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Handler="auth.handler",
                Role=role_arn,
                Code={"ZipFile": _package(AUTHORIZER)},
                Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            # IAM propagation exposes no condition to poll; back off before retrying.
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError("unreachable")


def _send(ctx, url, query, headers):
    """POST ``query`` to the published GraphQL endpoint -> (status, parsed body)."""
    resp = requests.post(
        url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json", **headers},
        timeout=30,
        verify=ctx.http_verify,
    )
    return resp.status_code, resp.json()


def _sigv4(ctx, url, query):
    """SigV4 headers over ``query`` for the appsync service, with the run's own keys."""
    env = ctx.subprocess_env()
    creds = Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )
    req = AWSRequest(
        method="POST",
        url=url,
        data=json.dumps({"query": query}),
        headers={"Content-Type": "application/json"},
    )
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    return {k: v for k, v in req.headers.items() if k.lower() != "content-type"}


def _until(read, ok, label, *, budget_s=180.0):
    """Repeat ``read()`` until ``ok`` accepts it; raise naming the last answer at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = read()
        if ok(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached in {budget_s}s, last {answer!r}")
        time.sleep(2)


def _denials(body):
    return [(e.get("errorType"), e.get("message"), e.get("path")) for e in body.get("errors") or []]


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A field marked @aws_iam nulls itself with one Unauthorized error for a Lambda-authorized
    and for a user-pool caller, each of whom reads its own mode's field; SigV4 reads it.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    idp = ctx.client("cognito-idp")
    appsync = ctx.client("appsync")

    role_name = ctx.unique_name("sim2real-iamrej-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-iamrej-")
    fn_arn = _new_function(lam, fn_name, role_arn)
    ctx.on_cleanup(
        _teardown(
            lambda f=fn_name: lam.delete_function(FunctionName=f), "ResourceNotFoundException"
        )
    )
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-iamrej-"),
        UserPoolTags={"sim2real": CHECK},
        DeletionProtection="INACTIVE",
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-iamrej-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-reader-")
    password = f"Zz9#{username}"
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
    id_token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-iamrej-"),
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
        StatementId="appsync-invoke",
        Action="lambda:InvokeFunction",
        Principal="appsync.amazonaws.com",
        SourceArn=api["arn"],
        SourceAccount=ctx.account,
    )

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _until(
        lambda: appsync.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] not in ("PROCESSING", "NOT_APPLICABLE"),
        "schema creation",
    )
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"
    appsync.create_data_source(apiId=api_id, name="mode_source", type="NONE")
    ctx.on_cleanup(
        _teardown(
            lambda: appsync.delete_data_source(apiId=api_id, name="mode_source"),
            "NotFoundException",
        )
    )
    for field, response in RESPONSES.items():
        appsync.create_resolver(
            apiId=api_id,
            typeName="Query",
            fieldName=field,
            dataSourceName="mode_source",
            requestMappingTemplate=NO_PAYLOAD,
            responseMappingTemplate=response,
        )
        ctx.on_cleanup(
            _teardown(
                lambda f=field: appsync.delete_resolver(apiId=api_id, typeName="Query", fieldName=f),
                "NotFoundException",
            )
        )

    ledger = "query { ledger }"
    status, body = _until(
        lambda: _send(ctx, url, ledger, _sigv4(ctx, url, ledger)),
        lambda r: r[0] == 200 and "data" in r[1],
        "a SigV4 read of the @aws_iam field",
    )
    assert body == {"data": {"ledger": "ledger-entry"}}, f"SigV4 read the @aws_iam field as {body!r}"

    holder = ctx.unique_name("h")
    lambda_auth = {"Authorization": f"allow-{holder}"}
    status, body = _until(
        lambda: _send(ctx, url, "query { badge }", lambda_auth),
        lambda r: r[0] == 200 and "data" in r[1],
        "a Lambda-authorized read of the @aws_lambda field",
    )
    assert body == {"data": {"badge": holder}}, f"the Lambda caller read its own field as {body!r}"
    status, body = _send(ctx, url, ledger, lambda_auth)
    assert (status, body.get("data")) == (200, {"ledger": None}), (
        f"the Lambda caller's read of the @aws_iam field answered HTTP {status}: {body!r}"
    )
    assert _denials(body) == [
        ("Unauthorized", "Not Authorized to access ledger on type Query", ["ledger"])
    ], f"the Lambda caller was refused the @aws_iam field as {_denials(body)!r}"

    pool_auth = {"Authorization": id_token}
    status, body = _until(
        lambda: _send(ctx, url, "query { member }", pool_auth),
        lambda r: r[0] == 200 and "data" in r[1],
        "a user-pool read of the @aws_cognito_user_pools field",
    )
    assert body == {"data": {"member": username}}, f"the pool user read its own field as {body!r}"
    status, body = _send(ctx, url, ledger, pool_auth)
    assert (status, body.get("data")) == (200, {"ledger": None}), (
        f"the pool user's read of the @aws_iam field answered HTTP {status}: {body!r}"
    )
    assert _denials(body) == [
        ("Unauthorized", "Not Authorized to access ledger on type Query", ["ledger"])
    ], f"the pool user was refused the @aws_iam field as {_denials(body)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
