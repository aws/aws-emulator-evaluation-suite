"""get-user-auth-factors-given-an-id-token-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-auth-factors-given-an-id-token-rejected"
GROUP = "auth-factors"
SERVICES = ["cognito-idp"]

_WRONG_TOKEN = ("NotAuthorizedException", "Invalid Access Token")


def _pw() -> str:
    return f"Qz4@{secrets.token_hex(12)}"


def _refused(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a success raises naming what came back."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned keys {sorted(reply)!r}")


def _quiet_missing(undo, code: str):
    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return _go


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetUserAuthFactors authorizes only with an access token: the ID token from the same sign-in
    is refused with NotAuthorizedException, while that sign-in's access token reads the user's factors.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUserAuthFactors.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-factors-pool-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quiet_missing(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                  "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-factors-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    person, password = ctx.unique_name("sim2real-factors-u-"), _pw()
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS",
                          TemporaryPassword=_pw())
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=password, Permanent=True)

    tokens = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": person, "PASSWORD": password},
    )["AuthenticationResult"]
    access, id_token = tokens["AccessToken"], tokens["IdToken"]
    assert access.count(".") == 2 and id_token.count(".") == 2 and access != id_token, (
        "the sign-in should return two distinct three-part JWTs as access and ID tokens"
    )

    before = idp.get_user_auth_factors(AccessToken=access)
    assert before["Username"] == person, (
        f"the access token read factors for {before['Username']!r}, expected {person!r}"
    )
    # The user has a password and no email, phone, passkey or MFA, so PASSWORD is its only factor.
    assert before.get("ConfiguredUserAuthFactors") == ["PASSWORD"], (
        f"a password-only user should list ['PASSWORD'], got {before.get('ConfiguredUserAuthFactors')!r}"
    )

    got = _refused(lambda: idp.get_user_auth_factors(AccessToken=id_token))
    assert got == _WRONG_TOKEN, f"an ID token as AccessToken returned {got!r}, expected {_WRONG_TOKEN!r}"

    after = idp.get_user_auth_factors(AccessToken=access)
    assert after["Username"] == person and after.get("ConfiguredUserAuthFactors") == before.get(
        "ConfiguredUserAuthFactors"
    ), f"after the refusal the access token read {after!r}, expected the earlier factors {before!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
