"""get-id-logins-of-two-identities-conflict."""
from __future__ import annotations

import base64
import json
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-logins-of-two-identities-conflict"
GROUP = "linked-logins"
SERVICES = ["cognito-identity"]


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_missing(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


def _login_key(id_token: str) -> str:
    """A user pool ID token's issuer host and path, which is its Logins key."""
    claims = id_token.split(".")[1]
    claims += "=" * (-len(claims) % 4)
    return json.loads(base64.urlsafe_b64decode(claims))["iss"].split("://", 1)[1]


def _signed_in(ctx, idp, people: tuple[str, ...]):
    """One user pool with an admin-auth client and an ID token per person."""
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-getid-merge-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_ignore_missing(lambda: idp.delete_user_pool(UserPoolId=pool),
                                   "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    tokens = {}
    for person in people:
        name = ctx.unique_name(f"sim2real-{person}-")
        password = f"Kp7&{uuid.uuid4().hex}"
        idp.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool, Username=name, Password=password,
                                    Permanent=True)
        auth = idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )
        tokens[person] = auth["AuthenticationResult"]["IdToken"]
    return {"ProviderName": _login_key(tokens[people[0]]), "ClientId": app}, tokens


def _providers_of(ci, identity_id: str) -> list[str]:
    return sorted(ci.describe_identity(IdentityId=identity_id).get("Logins", []))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetId given logins that already belong to two different authenticated identities is refused
    with ResourceConflictException and merges nothing; a login nobody owns yet joins the identity.
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    north, north_tokens = _signed_in(ctx, idp, ("ivy", "jon"))
    south, south_tokens = _signed_in(ctx, idp, ("kim", "lee"))
    n_key, s_key = north["ProviderName"], south["ProviderName"]

    pool_id = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real-getid-merge-"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[north, south],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(_ignore_missing(lambda: ci.delete_identity_pool(IdentityPoolId=pool_id),
                                   "ResourceNotFoundException"))

    ivy = ci.get_id(IdentityPoolId=pool_id, Logins={n_key: north_tokens["ivy"]})["IdentityId"]
    jon = ci.get_id(
        IdentityPoolId=pool_id, Logins={n_key: north_tokens["jon"], s_key: south_tokens["kim"]}
    )["IdentityId"]
    assert ivy != jon, "two users of one provider must not share an identity"

    got = _refusal(lambda: ci.get_id(
        IdentityPoolId=pool_id, Logins={n_key: north_tokens["ivy"], s_key: south_tokens["kim"]}
    ))
    assert got == ("ResourceConflictException", "Cannot merge these identities."), (
        f"GetId with logins of two identities answered {got!r}"
    )
    assert _providers_of(ci, ivy) == [n_key], (
        f"the refused GetId must not link the other login; the identity lists {_providers_of(ci, ivy)!r}"
    )
    assert _providers_of(ci, jon) == sorted([n_key, s_key]), (
        f"the other identity must keep both logins; it lists {_providers_of(ci, jon)!r}"
    )
    again = ci.get_id(IdentityPoolId=pool_id, Logins={s_key: south_tokens["kim"]})["IdentityId"]
    assert again == jon, "the conflicting login must still resolve to the identity that owns it"

    # Legal neighbour: the same call with an unowned second login links it to the first identity.
    joined = ci.get_id(
        IdentityPoolId=pool_id, Logins={n_key: north_tokens["ivy"], s_key: south_tokens["lee"]}
    )["IdentityId"]
    assert joined == ivy, "an unowned login must join the existing identity, not mint a new one"
    assert _providers_of(ci, ivy) == sorted([n_key, s_key]), (
        f"the joined identity should list both providers, it lists {_providers_of(ci, ivy)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
