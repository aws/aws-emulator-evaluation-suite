"""aws-cognito-user-pools-field-directive-rejects-sigv4-caller-on-iam-default."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-cognito-user-pools-field-directive-rejects-sigv4-caller-on-iam-default"
GROUP = "auth-directives"
SERVICES = ["appsync"]

SCHEMA = """schema { query: Query }
type Query {
  clubhouse: String @aws_cognito_user_pools
  foyer: String @aws_cognito_user_pools @aws_iam
}
"""

ANSWERS = {"clubhouse": "members-only", "foyer": "everyone-welcome"}

QUERY = json.dumps({"query": "query { clubhouse foyer }"})


def _undo_unless_gone(undo, *gone: str):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _until(probe, ok, what: str, limit_s: float = 120.0):
    """Repeat ``probe()`` until ``ok(result)``; raise naming ``what`` and the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        got = probe()
        if ok(got):
            return got
        if time.monotonic() > stop:
            raise AssertionError(f"gave up waiting for {what}; last answer {got!r}")
        time.sleep(2)


def _post(ctx, url: str, headers: dict):
    """POST the query; ``(status, body)``, or ``(None, reason)`` while the host does not answer."""
    try:
        resp = requests.post(url, data=QUERY, headers=headers, timeout=30, verify=ctx.http_verify)
    except requests.RequestException as exc:
        return None, repr(exc)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text


def _signed_headers(ctx, url: str) -> dict:
    """Headers that carry a SigV4 signature for ``appsync`` over the query."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=QUERY,
                     headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "appsync", ctx.region).add_auth(req)
    return dict(req.headers.items())


def _served(answer) -> bool:
    status, body = answer
    return status == 200 and isinstance(body, dict) and isinstance(body.get("data"), dict)


def _member_id_token(idp, pool_id: str, client_id: str, username: str) -> str:
    """Give the pool's own user a permanent password and return the ID token it signs in with."""
    # Upper and lower case, a digit and a symbol, from the user's own unique suffix.
    password = f"Pw9!Ab{username.rsplit('-', 1)[-1]}"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    token = auth["IdToken"]
    assert isinstance(token, str) and token.count(".") == 2, "the ID token is not a three-part JWT"
    return token


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On an AWS_IAM-default API with a user pool added, an @aws_cognito_user_pools-only field is
    nulled with one Unauthorized error for a SigV4 caller, while its @aws_cognito_user_pools
    @aws_iam sibling answers and the pool's own user reads both fields.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    appsync = ctx.client("appsync")
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-club-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo_unless_gone(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                                     "ResourceNotFoundException"))
    assert pool_id.startswith(f"{ctx.region}_"), f"unexpected user pool id shape {pool_id!r}"
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="club-reader", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    id_token = _member_id_token(idp, pool_id, client_id, username)

    api = appsync.create_graphql_api(
        name=ctx.unique_name("sim2real-club-api-"),
        authenticationType="AWS_IAM",
        additionalAuthenticationProviders=[{
            "authenticationType": "AMAZON_COGNITO_USER_POOLS",
            "userPoolConfig": {"userPoolId": pool_id, "awsRegion": ctx.region},
        }],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_undo_unless_gone(lambda a=api_id: appsync.delete_graphql_api(apiId=a),
                                     "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"unexpected apiId shape {api_id!r}"

    appsync.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    built = _until(lambda: appsync.get_schema_creation_status(apiId=api_id),
                   lambda r: r["status"] in ("SUCCESS", "FAILED", "NOT_APPLICABLE"),
                   "the schema to build")
    assert built["status"] == "SUCCESS", f"schema creation ended {built!r}"
    appsync.create_data_source(apiId=api_id, name="fixed_source", type="NONE")
    for field, value in ANSWERS.items():
        appsync.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName="fixed_source",
            runtime={"name": "APPSYNC_JS", "runtimeVersion": "1.0.0"},
            code=(f"export function request(ctx) {{ return {{ payload: {json.dumps(value)} }}; }}\n"
                  "export function response(ctx) { return ctx.result; }\n"),
        )
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    # The pool's own user reads both fields, so the user-pool path is live.
    member = {"Content-Type": "application/json", "Authorization": id_token}
    status, body = _until(lambda: _post(ctx, url, member), _served,
                          "the endpoint to serve the pool user")
    assert body == {"data": ANSWERS}, f"the pool user read {body!r}"

    # The SigV4 caller passes IAM but not the user-pool-only field.
    status, body = _until(lambda: _post(ctx, url, _signed_headers(ctx, url)), _served,
                          "the endpoint to serve a signed caller")
    assert body["data"] == {"clubhouse": None, "foyer": ANSWERS["foyer"]}, (
        f"expected a null user-pool field and the shared field for SigV4, got {body!r}"
    )
    errors = body.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", "Not Authorized to access clubhouse on type Query", ["clubhouse"])
    assert got == want, f"expected the SigV4 refusal {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
