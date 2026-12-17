"""get-id-finds-the-identity-a-developer-call-linked-a-user-pool-login-to."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-finds-the-identity-a-developer-call-linked-a-user-pool-login-to"
GROUP = "identity-resolution"
SERVICES = ["cognito-identity"]

_LIST_WAIT_S = 60.0
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _regional_id(ctx, value: str, what: str) -> str:
    """``value`` unchanged once it is shaped ``<region>:<uuid>``, the form both pool and identity ids take."""
    assert re.fullmatch(re.escape(ctx.region) + ":" + _UUID, value), (
        f"{what} is not <region>:<uuid>: {value[:16]!r}..."
    )
    return value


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


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> str:
    """A fresh ID token for ``username`` from an admin password sign-in."""
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["IdToken"]


def _member(ctx, idp, pool_id: str, label: str) -> tuple[str, str]:
    """A confirmed user with a permanent password; returns ``(username, password)``."""
    username = ctx.unique_name(label)
    password = "Kx7$" + ctx.unique_name("Pw")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    return username, password


def _identities(cid, pool_id: str) -> set[str]:
    """Every identity id the pool lists, following NextToken."""
    seen: set[str] = set()
    kwargs = {"IdentityPoolId": pool_id, "MaxResults": 60}
    while True:
        page = cid.list_identities(**kwargs)
        seen.update(i["IdentityId"] for i in page.get("Identities", []))
        if not page.get("NextToken"):
            return seen
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A user pool login linked through GetOpenIdTokenForDeveloperIdentity is found by GetId, on
    every later sign-in, as that same identity; another user's login creates a new one.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")

    user_pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-linked-find"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    assert re.fullmatch(re.escape(ctx.region) + r"_[0-9A-Za-z]+", user_pool_id), (
        f"user pool id is not <region>_<suffix>: {user_pool_id[:16]!r}..."
    )
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=user_pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=user_pool_id, ClientName="app", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    alice = _member(ctx, idp, user_pool_id, "alice")
    bob = _member(ctx, idp, user_pool_id, "bob")
    provider = f"cognito-idp.{ctx.region}.amazonaws.com/{user_pool_id}"
    developer = ctx.unique_name("login.sim2real.find").lower()

    pool_id = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_linked_find").replace("-", "_"),
        AllowUnauthenticatedIdentities=False, DeveloperProviderName=developer,
        CognitoIdentityProviders=[{"ProviderName": provider, "ClientId": client_id,
                                   "ServerSideTokenCheck": False}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _regional_id(ctx, pool_id, "identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=pool_id),
                             "ResourceNotFoundException"))

    linked = cid.get_open_id_token_for_developer_identity(
        IdentityPoolId=pool_id,
        Logins={developer: alice[0], provider: _sign_in(idp, user_pool_id, client_id, *alice)},
    )["IdentityId"]
    _regional_id(ctx, linked, "developer-linked identity id")
    logins = sorted(cid.describe_identity(IdentityId=linked).get("Logins", []))
    assert logins == sorted([developer, provider]), f"linked identity holds logins {logins!r}"

    found = cid.get_id(IdentityPoolId=pool_id,
                       Logins={provider: _sign_in(idp, user_pool_id, client_id, *alice)})["IdentityId"]
    assert found == linked, (
        f"GetId for the linked login returned {found[:12]!r}..., not the developer-linked identity"
    )
    again = cid.get_id(IdentityPoolId=pool_id,
                       Logins={provider: _sign_in(idp, user_pool_id, client_id, *alice)})["IdentityId"]
    assert again == linked, "a later sign-in of the same user resolved to another identity"

    other = cid.get_id(IdentityPoolId=pool_id,
                       Logins={provider: _sign_in(idp, user_pool_id, client_id, *bob)})["IdentityId"]
    _regional_id(ctx, other, "second user's identity id")
    assert other != linked, "a second user's login resolved to the first user's identity"
    other_logins = cid.describe_identity(IdentityId=other).get("Logins", [])
    assert other_logins == [provider], f"the second user's new identity holds {other_logins!r}"

    want = {linked, other}
    deadline = time.monotonic() + _LIST_WAIT_S
    while True:
        seen = _identities(cid, pool_id)
        if seen == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert seen == want, f"pool lists {len(seen)} identities, want exactly the 2 resolved"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
