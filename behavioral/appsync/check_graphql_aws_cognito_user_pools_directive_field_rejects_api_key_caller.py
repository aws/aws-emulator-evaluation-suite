"""graphql-aws-cognito-user-pools-directive-field-rejects-api-key-caller."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "graphql-aws-cognito-user-pools-directive-field-rejects-api-key-caller"
GROUP = "field-authorization-denied"
SERVICES = ["appsync"]

# `members` admits only user-pool tokens; `lobby` admits user-pool tokens and API keys.
SCHEMA = """
type Query {
  members: String @aws_cognito_user_pools
  lobby: String @aws_cognito_user_pools @aws_api_key
}
schema { query: Query }
"""

QUERY = "query Rooms { members lobby }"
FIELD_VALUES = {"members": "members-answer", "lobby": "lobby-answer"}


def _guard(undo, *gone):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


def _wait_for(read, done, what, budget_s=150.0):
    stop = time.monotonic() + budget_s
    while True:
        result = read()
        if done(result):
            return result
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last={result!r}")
        time.sleep(2.0)


def _tls(ctx):
    verify = ctx.http_verify
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url, headers):
    body = json.dumps({"query": QUERY}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": "application/json", **headers}
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(ctx)) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        text = exc.read()
        try:
            return exc.code, json.loads(text or b"{}")
        except ValueError:
            return exc.code, {"unparsed": text.decode(errors="replace")}
    except (urllib.error.URLError, OSError) as exc:
        return None, str(exc)


def _answered(result):
    status, doc = result
    return status == 200 and isinstance(doc, dict) and isinstance(doc.get("data"), dict)


def _id_token(idp, pool_id, client_id, user):
    """Sign the pool's own user in with a permanent password and return its ID token."""
    secret = "Pw1!" + user.replace("-", "")[-20:] + "zQ"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )
    return auth["AuthenticationResult"]["IdToken"]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An @aws_cognito_user_pools-only field is refused to an API-key caller as a null with an
    Unauthorized entry, while its sibling that also admits API keys resolves and a pool user gets both.

    Reference: https://docs.aws.amazon.com/appsync/latest/devguide/security-authz.html
    """
    idp = ctx.client("cognito-idp")
    svc = ctx.client("appsync")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cupdir-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guard(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                          "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-cupdir-client", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    api = svc.create_graphql_api(
        name=ctx.unique_name("sim2real-cupdir-"),
        authenticationType="API_KEY",
        additionalAuthenticationProviders=[{
            "authenticationType": "AMAZON_COGNITO_USER_POOLS",
            "userPoolConfig": {"userPoolId": pool_id, "awsRegion": ctx.region},
        }],
        tags={"sim2real": CHECK},
    )["graphqlApi"]
    api_id = api["apiId"]
    ctx.on_cleanup(_guard(lambda: svc.delete_graphql_api(apiId=api_id), "NotFoundException"))

    svc.start_schema_creation(apiId=api_id, definition=SCHEMA.encode())
    state = _wait_for(
        lambda: svc.get_schema_creation_status(apiId=api_id),
        lambda r: r["status"] in ("SUCCESS", "ACTIVE", "FAILED"),
        "schema creation to finish",
    )
    assert state["status"] in ("SUCCESS", "ACTIVE"), f"schema was refused: {state!r}"

    source = svc.create_data_source(apiId=api_id, name="fixed", type="NONE")["dataSource"]["name"]
    for field, value in FIELD_VALUES.items():
        svc.create_resolver(
            apiId=api_id, typeName="Query", fieldName=field, dataSourceName=source,
            requestMappingTemplate=json.dumps({"version": "2018-05-29", "payload": value}),
            responseMappingTemplate="$util.toJson($context.result)",
        )
    key = svc.create_api_key(apiId=api_id)["apiKey"]["id"]
    url = ctx.endpoint_url(api["uris"]["GRAPHQL"])

    status, doc = _wait_for(lambda: _post(ctx, url, {"x-api-key": key}), _answered,
                            "an API-key caller to be answered")
    assert status == 200, f"expected HTTP 200 with partial data for the API key, got {status} {doc!r}"
    data = doc["data"]
    assert data.get("lobby") == "lobby-answer", (
        f"expected the field that also admits API keys to resolve, got {data!r}"
    )
    assert "members" in data and data["members"] is None, (
        f"expected the user-pool-only field present and null for an API key, got {data!r}"
    )
    errors = doc.get("errors")
    assert isinstance(errors, list) and len(errors) == 1, f"expected one error, got {errors!r}"
    got = (errors[0].get("errorType"), errors[0].get("message"), errors[0].get("path"))
    want = ("Unauthorized", "Not Authorized to access members on type Query", ["members"])
    assert got == want, f"expected the API-key refusal {want!r}, got {got!r}"

    token = _id_token(idp, pool_id, client_id, ctx.unique_name("sim2real-member-"))
    status, doc = _wait_for(lambda: _post(ctx, url, {"Authorization": token}), _answered,
                            "a user-pool caller to be answered")
    assert status == 200, f"expected HTTP 200 for the pool user's token, got {status} {doc!r}"
    assert doc["data"] == FIELD_VALUES, (
        f"expected a pool user to resolve both fields {FIELD_VALUES!r}, got {doc!r}"
    )
    assert not doc.get("errors"), f"expected no errors for the pool user, got {doc['errors']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
