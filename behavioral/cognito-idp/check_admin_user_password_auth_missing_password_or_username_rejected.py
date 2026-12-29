"""admin-user-password-auth-missing-password-or-username-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-user-password-auth-missing-password-or-username-rejected"
GROUP = "admin-sign-in"
SERVICES = ["cognito-idp"]

_SECRET = "Rw6$kBn3!yQs8uJd"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """ADMIN_USER_PASSWORD_AUTH needs both USERNAME and PASSWORD: leaving out either is an
    InvalidParameterException naming the missing parameter, and the user stays able to sign in.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-minauth-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-minauth-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    user = ctx.unique_name("sim2real-minauth-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda p=pool_id, u=user: idp.admin_delete_user(UserPoolId=p, Username=u),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)

    def sign_in(params: dict):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters=params,
        )

    no_password = _refusal(lambda: sign_in({"USERNAME": user}))
    assert no_password == ("InvalidParameterException", "Missing required parameter PASSWORD"), (
        f"ADMIN_USER_PASSWORD_AUTH without PASSWORD gave {no_password!r}"
    )
    no_username = _refusal(lambda: sign_in({"PASSWORD": _SECRET}))
    assert no_username == ("InvalidParameterException", "Missing required parameter USERNAME"), (
        f"ADMIN_USER_PASSWORD_AUTH without USERNAME gave {no_username!r}"
    )

    state = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert (state["UserStatus"], state["Enabled"]) == ("CONFIRMED", True), (
        f"after the refused sign-ins the user reads {state['UserStatus']!r} enabled={state['Enabled']!r}"
    )

    full = sign_in({"USERNAME": user, "PASSWORD": _SECRET})
    assert "ChallengeName" not in full, f"the complete request met challenge {full.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=full["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == user, f"the complete request issued a token for {who!r}, expected {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
