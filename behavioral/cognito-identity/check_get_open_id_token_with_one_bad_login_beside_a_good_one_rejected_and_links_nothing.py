"""get-open-id-token-with-one-bad-login-beside-a-good-one-rejected-and-links-nothing."""
from __future__ import annotations

import base64
import json
import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-open-id-token-with-one-bad-login-beside-a-good-one-rejected-and-links-nothing"
GROUP = "linking"
SERVICES = ["cognito-identity"]


def _gone_ok(undo, *missing: str):
    """Cleanup calling ``undo``; only the resource's own not-found codes are tolerated."""

    def _call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _call


def _rejection(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an answer fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _sub(token: str) -> str:
    """The ``sub`` claim of a compact JWT."""
    body = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["sub"]


def _provider_with_member(ctx, idp, label: str) -> tuple[str, str, str]:
    """A user pool, app client and one confirmed member; returns (Logins key, client id, ID token)."""
    up = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-badlink-{label}-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _gone_ok(lambda p=up: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )
    app = idp.create_user_pool_client(
        UserPoolId=up,
        ClientName=f"badlink-{label}",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    password = f"Bl3${uuid.uuid4().hex[:14]}"
    user = f"member-{label}"
    idp.admin_create_user(UserPoolId=up, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=up, Username=user, Password=password, Permanent=True)
    out = idp.admin_initiate_auth(
        UserPoolId=up,
        ClientId=app,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]
    return f"cognito-idp.{ctx.region}.amazonaws.com/{up}", app, out["IdToken"]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetOpenIdToken whose Logins pair the identity's valid token with a token issued for another
    provider is refused whole: no token, and the second provider is not linked until a valid token.

    Reference: https://docs.aws.amazon.com/cognitoidentity/latest/APIReference/API_GetOpenIdToken.html
    """
    idp = ctx.client("cognito-idp")
    ci = ctx.client("cognito-identity")
    key_a, app_a, token_a = _provider_with_member(ctx, idp, "a")
    key_b, app_b, token_b = _provider_with_member(ctx, idp, "b")

    pool = ci.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_badlink_"),
        AllowUnauthenticatedIdentities=False,
        AllowClassicFlow=True,
        CognitoIdentityProviders=[
            {"ProviderName": key_a, "ClientId": app_a},
            {"ProviderName": key_b, "ClientId": app_b},
        ],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    ctx.on_cleanup(
        _gone_ok(lambda: ci.delete_identity_pool(IdentityPoolId=pool), "ResourceNotFoundException")
    )

    identity = ci.get_id(IdentityPoolId=pool, Logins={key_a: token_a})["IdentityId"]
    shape = rf"{re.escape(ctx.region)}:[0-9a-f]{{8}}(-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}"
    assert re.fullmatch(shape, identity), "GetId returned an id not in REGION:GUID form"
    alone = ci.get_open_id_token(IdentityId=identity, Logins={key_a: token_a})
    assert alone["IdentityId"] == identity, "the identity's own login vended for another identity"

    # The second entry carries provider A's token under provider B's key: its issuer is wrong.
    got = _rejection(
        lambda: ci.get_open_id_token(IdentityId=identity, Logins={key_a: token_a, key_b: token_a})
    )
    expected = ("NotAuthorizedException", "Invalid login token. Issuer doesn't match providerName")
    assert got == expected, f"the Logins with one mismatched token answered {got!r}"

    held = ci.describe_identity(IdentityId=identity).get("Logins", [])
    assert held == [key_a], f"after the refusal the identity holds {len(held)} provider(s)"

    linked = ci.get_open_id_token(IdentityId=identity, Logins={key_a: token_a, key_b: token_b})
    assert linked["IdentityId"] == identity, "linking the valid second login moved the identity"
    assert _sub(linked["Token"]) == identity, "the linked token names another subject"
    after = sorted(ci.describe_identity(IdentityId=identity).get("Logins", []))
    assert after == sorted([key_a, key_b]), f"the valid link left {len(after)} provider(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
