"""developer-token-for-a-new-user-beside-a-linked-login-returns-that-identity."""
from __future__ import annotations

import base64
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "developer-token-for-a-new-user-beside-a-linked-login-returns-that-identity"
GROUP = "identity-resolution"
SERVICES = ["cognito-identity"]

_LIST_WAIT_S = 60.0
_GUID = "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _payload(jwt: str) -> dict:
    """The claims of a compact JWS."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _listed(cid, pool_id: str) -> set[str]:
    """The identity ids the pool lists across every page."""
    ids: set[str] = set()
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = cid.list_identities(IdentityPoolId=pool_id, MaxResults=60, **extra)
        ids.update(i["IdentityId"] for i in page.get("Identities", []))
        token = page.get("NextToken")
        if not token:
            return ids


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Given a developer user never seen before beside a user pool login an identity already holds,
    GetOpenIdTokenForDeveloperIdentity returns that pre-existing identity and links the user to it.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetOpenIdTokenForDeveloperIdentity.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")

    user_pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-dev-beside"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}_\w+", user_pool_id), (
        f"user pool id {user_pool_id[:14]!r}... is not prefixed with the region and an underscore"
    )
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool_id, ClientName="web", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("carol")
    password = "Vb4%" + ctx.unique_name("Pw")
    idp.admin_create_user(UserPoolId=user_pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=user_pool_id, Username=username, Password=password,
                                Permanent=True)
    id_token = idp.admin_initiate_auth(
        UserPoolId=user_pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    developer = ctx.unique_name("login.sim2real.beside").lower()
    dev_user = ctx.unique_name("backend-user")

    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_dev_beside").replace("-", "_"),
        AllowUnauthenticatedIdentities=False, DeveloperProviderName=developer,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id,
                                   "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", pool_id), (
        f"identity pool id {pool_id[:14]!r}... is not the region, a colon and a GUID"
    )
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    existing = cid.get_id(IdentityPoolId=pool_id, Logins={provider: id_token})["IdentityId"]
    assert re.fullmatch(rf"{re.escape(ctx.region)}:{_GUID}", existing), (
        f"GetId returned {existing[:14]!r}..., not the region, a colon and a GUID"
    )
    before = cid.describe_identity(IdentityId=existing).get("Logins", [])
    assert before == [provider], f"the user pool identity starts with logins {before!r}"

    issued = cid.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: dev_user, provider: id_token})
    assert issued["IdentityId"] == existing, (
        f"the developer call returned {issued['IdentityId'][:12]!r}..., not the identity the login holds"
    )
    claims = _payload(issued["Token"])
    assert claims.get("sub") == existing, "the developer token's sub is not the pre-existing identity"
    assert claims.get("aud") == pool_id, "the developer token's aud is not the identity pool"

    after = sorted(cid.describe_identity(IdentityId=existing).get("Logins", []))
    assert after == sorted([developer, provider]), f"identity logins after the call are {after!r}"
    looked = cid.lookup_developer_identity(
        IdentityPoolId=pool_id, DeveloperUserIdentifier=dev_user, MaxResults=10)
    assert looked["IdentityId"] == existing, "the developer user resolves to another identity"
    assert looked.get("DeveloperUserIdentifierList") == [dev_user], (
        f"the identity lists developer users {looked.get('DeveloperUserIdentifierList')!r}"
    )

    repeat = cid.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id, Logins={developer: dev_user})["IdentityId"]
    assert repeat == existing, "the developer user alone resolved to another identity"

    deadline = time.monotonic() + _LIST_WAIT_S
    while True:
        seen = _listed(cid, pool_id)
        if seen == {existing} or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == {existing}, f"pool lists {len(seen)} identities, want only the pre-existing one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
