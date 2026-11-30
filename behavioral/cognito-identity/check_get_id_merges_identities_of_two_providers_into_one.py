"""get-id-merges-identities-of-two-providers-into-one."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-merges-identities-of-two-providers-into-one"
GROUP = "merging"
SERVICES = ["cognito-identity"]

_SECRET = "Gk7#mature-Lantern42"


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
        PoolName=ctx.unique_name(f"sim2real-gmrg-{label}-"), UserPoolTags={"sim2real": CHECK}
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
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetId with two logins already resolving to two identities, each holding a different provider,
    merges them: both logins then resolve and vend tokens for one identity holding both providers.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetId.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")

    pool_a, client_a, key_a = _provider(ctx, idp, "a")
    pool_b, client_b, key_b = _provider(ctx, idp, "b")
    left = _sign_in(idp, pool_a, client_a, "left-member")
    right = _sign_in(idp, pool_b, client_b, "right-member")

    ipid = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_gmrg_"),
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

    left_id = ci.get_id(IdentityPoolId=ipid, Logins={key_a: left})["IdentityId"]
    right_id = ci.get_id(IdentityPoolId=ipid, Logins={key_b: right})["IdentityId"]
    assert left_id != right_id, "logins of two providers minted one identity before any link"
    assert ci.describe_identity(IdentityId=left_id)["Logins"] == [key_a], (
        "before the merge the first identity should hold only its own provider"
    )

    merged = ci.get_id(IdentityPoolId=ipid, Logins={key_a: left, key_b: right})["IdentityId"]
    assert merged in (left_id, right_id), "the merge minted a third identity instead of keeping one"

    via_left = ci.get_id(IdentityPoolId=ipid, Logins={key_a: left})["IdentityId"]
    via_right = ci.get_id(IdentityPoolId=ipid, Logins={key_b: right})["IdentityId"]
    assert via_left == merged, "after the merge the first login resolves to another identity"
    assert via_right == merged, "after the merge the second login resolves to another identity"

    providers = sorted(ci.describe_identity(IdentityId=merged)["Logins"])
    assert providers == sorted([key_a, key_b]), (
        f"the merged identity should hold both providers, DescribeIdentity listed {len(providers)}"
    )

    for key, token in ((key_a, left), (key_b, right)):
        vended = ci.get_open_id_token(IdentityId=merged, Logins={key: token})
        assert vended["IdentityId"] == merged, "a login of the merged identity vended for another"
        assert _subject(vended["Token"]) == merged, "the vended token names another subject"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
