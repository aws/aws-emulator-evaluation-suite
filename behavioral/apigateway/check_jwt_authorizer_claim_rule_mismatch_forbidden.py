"""jwt-authorizer-claim-rule-mismatch-forbidden."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "jwt-authorizer-claim-rule-mismatch-forbidden"
GROUP = "jwt-authorizers"
SERVICES = ["apigateway"]

_STAGE = "live"


def _undo(delete, *gone_codes):
    def call():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _get(url, verify, token=None):
    """(status, parsed JSON body) of a GET, carrying ``token`` as a bearer token when given."""
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"null")


def _first_ok(url, verify, token, attempts=10):
    """Read ``url`` until a new stage serves it with 200, at most ``attempts`` reads."""
    seen = None
    for n in range(attempts):
        seen = _get(url, verify, token)
        if seen[0] == 200:
            return seen
        time.sleep(min(2 ** n, 8))  # backs off from 1 s while a new stage rolls out
    raise AssertionError(f"the matching route never answered 200; last answer {seen!r}")


def _claim_authorizer(ag, api_id, name, issuer, client_id, token_use):
    return ag.create_authorizer(
        restApiId=api_id,
        name=name,
        type="JWT",
        identitySource="method.request.header.Authorization",
        jwtConfiguration={
            "issuers": [
                {
                    "issuer": issuer,
                    "audiences": [client_id],
                    "additionalClaims": [
                        {"claimName": "token_use", "format": "SINGLE_STRING",
                         "required": True, "expectedValues": [token_use]}
                    ],
                }
            ],
            "defaultAlgorithms": ["RS256"],
        },
    )["id"]


def _mock_route(ag, api_id, parent_id, part, authorizer_id):
    resource_id = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="JWT", authorizerId=authorizer_id)
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"route": part})},
    )


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A JWT-authorized stage serves an ID token whose token_use claim meets the route's claim rule,
    forbids the same valid token on a route whose rule expects another value, and refuses a request
    with no token.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-jwt-authorizer-create.html
    """
    ag = ctx.client("apigateway")
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-jwtclaim-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-jwtclaim-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("sim2real-jwtclaim-user-")
    password = f"Aa1!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    id_token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]
    # The pool's documented OIDC issuer; it is the iss claim of the tokens the pool signs.
    issuer = f"https://cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    created = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-jwtclaim-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    id_rule = _claim_authorizer(ag, api_id, "id-tokens", issuer, client_id, "id")
    access_rule = _claim_authorizer(ag, api_id, "access-tokens", issuer, client_id, "access")
    _mock_route(ag, api_id, created["rootResourceId"], "profile", id_rule)
    _mock_route(ag, api_id, created["rootResourceId"], "ledger", access_rule)
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)

    base = ctx.api_url(api_id, _STAGE)
    served = _first_ok(f"{base}/profile", ctx.http_verify, id_token)
    assert served == (200, {"route": "profile"}), f"the matching route answered {served!r}"

    forbidden = _get(f"{base}/ledger", ctx.http_verify, id_token)
    assert forbidden == (403, {"Message": "Access Denied"}), (
        f"a token failing the claim rule was answered {forbidden!r}"
    )

    anonymous = _get(f"{base}/profile", ctx.http_verify)
    assert anonymous == (401, {"message": "Unauthorized"}), (
        f"a request with no token was answered {anonymous!r}"
    )

    again = _get(f"{base}/profile", ctx.http_verify, id_token)
    assert again == (200, {"route": "profile"}), f"the matching route then answered {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
