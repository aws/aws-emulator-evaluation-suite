"""get-open-id-token-merging-an-identity-of-the-same-provider-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-merging-an-identity-of-the-same-provider-rejected"
GROUP = "merging"
SERVICES = ["cognito-identity"]

_SECRET = "Gk7#mature-Lantern42"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check, naming the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone(undo, *missing: str):
    """Cleanup that runs ``undo`` and accepts only the resource's own not-found codes."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _provider(ctx, idp, label: str) -> tuple[str, str, str]:
    """A tagged user pool and app client; returns (pool id, client id, Logins key)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-oidm-{label}-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"app-{label}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    return pool_id, client_id, f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    """Create a confirmed user in the pool and return its ID token."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    result = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    return result["AuthenticationResult"]["IdToken"]


def _subject(token: str) -> str:
    """The ``sub`` claim of an OpenID token, read from its payload segment."""
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["sub"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken refuses to absorb an identity holding another user of a provider the caller's
    identity already holds; both identities stay as they were, and once freed the merge succeeds and
    moves the provider off the absorbed identity.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetOpenIdToken.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")

    pool_a, client_a, key_a = _provider(ctx, idp, "a")
    pool_b, client_b, key_b = _provider(ctx, idp, "b")
    owner = _sign_in(idp, pool_a, client_a, "owner-member")
    rival = _sign_in(idp, pool_a, client_a, "rival-member")
    anchor = _sign_in(idp, pool_b, client_b, "anchor-member")

    ipid = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_oidm_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[
            {"ProviderName": key_a, "ClientId": client_a},
            {"ProviderName": key_b, "ClientId": client_b},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _gone(lambda: ci.delete_identity_pool(IdentityPoolId=ipid), "ResourceNotFoundException")
    )

    main_id = ci.get_id(IdentityPoolId=ipid, Logins={key_a: owner, key_b: anchor})["IdentityId"]
    rival_id = ci.get_id(IdentityPoolId=ipid, Logins={key_a: rival})["IdentityId"]
    assert rival_id != main_id, "two users of one provider resolved to the same identity"

    # Positive control: the identity's own login vends a token whose subject is that identity.
    ok = ci.get_open_id_token(IdentityId=main_id, Logins={key_b: anchor})
    assert ok["IdentityId"] == main_id, "GetOpenIdToken with the identity's own login switched identity"
    assert _subject(ok["Token"]) == main_id, "the vended token names another identity as its subject"

    got = _refusal(
        lambda: ci.get_open_id_token(IdentityId=main_id, Logins={key_b: anchor, key_a: rival})
    )
    assert got == ("ResourceConflictException", "Cannot merge these identities."), (
        f"absorbing an identity of the same provider gave {got!r}"
    )

    # Neither identity changed: the rival still resolves to and vends for its own identity.
    assert ci.get_id(IdentityPoolId=ipid, Logins={key_a: rival})["IdentityId"] == rival_id, (
        "after the refusal the rival login no longer resolves to its own identity"
    )
    rival_token = ci.get_open_id_token(IdentityId=rival_id, Logins={key_a: rival})
    assert _subject(rival_token["Token"]) == rival_id, "the rival identity vends for another subject"
    rival_providers = ci.describe_identity(IdentityId=rival_id)["Logins"]
    assert rival_providers == [key_a], (
        f"the rival identity should still hold only its own provider, got {len(rival_providers)}"
    )
    main_providers = sorted(ci.describe_identity(IdentityId=main_id)["Logins"])
    assert main_providers == sorted([key_a, key_b]), (
        f"the caller's identity should still hold both providers, got {len(main_providers)}"
    )

    ci.unlink_identity(
        IdentityId=main_id, Logins={key_a: owner, key_b: anchor}, LoginsToRemove=[key_a]
    )

    merged = ci.get_open_id_token(IdentityId=main_id, Logins={key_b: anchor, key_a: rival})
    assert merged["IdentityId"] == main_id, "the freed merge returned another identity"
    assert _subject(merged["Token"]) == main_id, "the merged token names another identity as subject"
    absorbed = ci.get_id(IdentityPoolId=ipid, Logins={key_a: rival})["IdentityId"]
    assert absorbed == main_id, "after the merge the rival login still resolves to its old identity"
    assert key_a not in ci.describe_identity(IdentityId=rival_id).get("Logins", []), (
        "after the merge the absorbed identity still holds the provider it gave up"
    )
    final = sorted(ci.describe_identity(IdentityId=main_id)["Logins"])
    assert final == sorted([key_a, key_b]), (
        f"the merged identity should hold both providers, got {len(final)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
