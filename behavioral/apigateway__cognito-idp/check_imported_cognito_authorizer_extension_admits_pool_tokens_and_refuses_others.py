"""imported-cognito-authorizer-extension-admits-pool-tokens-and-refuses-others."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-cognito-authorizer-extension-admits-pool-tokens-and-refuses-others"
GROUP = "authorizers"
SERVICES = ["apigateway", "cognito-idp"]

_UNAUTHORIZED = '{"message":"Unauthorized"}'


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """An imported cognito_user_pools scheme becomes the method's COGNITO_USER_POOLS authorizer: the
    pool's ID token is served with its claims, no token gets 401 and a forged signature 403 Access
    Denied (AWS answers 403 where the troubleshooting guide states 401 for an incorrect ID token).

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-enable-cognito-user-pool.html
    """
    idp, ag = ctx.client("cognito-idp"), ctx.client("apigateway")
    pool_arn, token, username = _pool_token(ctx, idp)
    doc = {
        "swagger": "2.0",
        "info": {"title": ctx.unique_name("sim2real-cogimp-"), "version": "1"},
        "securityDefinitions": {"pool": {
            "type": "apiKey", "name": "Authorization", "in": "header",
            "x-amazon-apigateway-authtype": "cognito_user_pools",
            "x-amazon-apigateway-authorizer": {"type": "cognito_user_pools", "providerARNs": [pool_arn]},
        }},
        "paths": {"/me": {"get": {
            "security": [{"pool": []}],
            "produces": ["application/json"],
            "responses": {"200": {"description": "ok"}},
            "x-amazon-apigateway-integration": {
                "type": "mock",
                "requestTemplates": {"application/json": '{"statusCode": 200}'},
                "responses": {"default": {"statusCode": "200", "responseTemplates": {
                    "application/json": '{"user": "$context.authorizer.claims[\'cognito:username\']"}'}}},
            },
        }}},
    }
    api_id = _retry(ag.import_rest_api, body=json.dumps(doc).encode(),
                    parameters={"endpointConfigurationTypes": "REGIONAL"})["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    _retry(ag.tag_resource, resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
           tags={"sim2real": CHECK})

    authorizers = ag.get_authorizers(restApiId=api_id)["items"]
    shapes = [(a["name"], a["type"], a.get("providerARNs"), a.get("identitySource")) for a in authorizers]
    assert shapes == [("pool", "COGNITO_USER_POOLS", [pool_arn], "method.request.header.Authorization")], (
        f"the imported authorizer reads back as {shapes!r}"
    )
    me = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/me")
    m = ag.get_method(restApiId=api_id, resourceId=me, httpMethod="GET")
    wired = (m.get("authorizationType"), m.get("authorizerId"))
    assert wired == ("COGNITO_USER_POOLS", authorizers[0]["id"]), f"GET /me is wired as {wired!r}"

    _retry(ag.create_deployment, restApiId=api_id, stageName="live")
    url = f"{ctx.rest_api_url(api_id, 'live')}/me"
    served = _poll(ctx, url, {"Authorization": token})
    assert served == (200, json.dumps({"user": username})), f"the pool's ID token got {served!r}"

    missing = _get(ctx, url, {})
    assert missing == (401, _UNAUTHORIZED), f"no Authorization header got {missing!r}"
    head, payload, _sig = token.split(".")
    forged = f"{head}.{payload}.{'A' * 342}"
    got = _get(ctx, url, {"Authorization": forged})
    assert got == (403, '{"Message":"Access Denied"}'), f"the token with a forged signature got {got!r}"
    again = _get(ctx, url, {"Authorization": token})
    assert again == (200, json.dumps({"user": username})), f"the genuine token after refusals got {again!r}"


def _pool_token(ctx, idp):
    """A user pool with one confirmed user and that user's ID token."""
    pool = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-cogimp-pool-"),
                                UserPoolTags={"sim2real": CHECK})["UserPool"]
    pool_id = pool["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-cogimp-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-user-")
    password = f"Aa1!{secrets.token_urlsafe(18)}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    auth = idp.admin_initiate_auth(UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
                                   AuthParameters={"USERNAME": username, "PASSWORD": password})
    return pool["Arn"], auth["AuthenticationResult"]["IdToken"], username


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
    """GET until the new stage answers something other than 403/404."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            last = _get(ctx, url, headers)
            if last[0] not in (403, 404):
                return last
        except requests.RequestException as exc:
            last = (None, repr(exc))
        if time.monotonic() > deadline:
            return last
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
