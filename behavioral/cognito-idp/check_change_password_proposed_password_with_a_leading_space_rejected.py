"""change-password-proposed-password-with-a-leading-space-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-proposed-password-with-a-leading-space-rejected"
GROUP = "password-bounds"
SERVICES = ["cognito-idp"]

ORIGINAL = "Orig1nal%Pass"
INNER_SPACE = "Next2 Pass%word"
LEADING_SPACE = " Lead3Pass%word"


def _client_error(call) -> tuple[str, str]:
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


def _guarded(remove, *absent: str):
    def cleanup() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return cleanup


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ChangePassword accepts a space inside a proposed password, which then signs in, and refuses
    one that starts with a space, leaving the current password in force.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chpw-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                            "ResourceNotFoundException"))

    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="sim2real-chpw-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_guarded(lambda p=pool, a=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=a),
                            "ResourceNotFoundException"))

    user = ctx.unique_name("sim2real-chpw-u-")
    idp.admin_create_user(UserPoolId=pool, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_guarded(lambda p=pool, u=user: idp.admin_delete_user(UserPoolId=p, Username=u),
                            "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool, Username=user, Password=ORIGINAL, Permanent=True)

    def login(secret: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )

    access = login(ORIGINAL)["AuthenticationResult"]["AccessToken"]

    idp.change_password(PreviousPassword=ORIGINAL, ProposedPassword=INNER_SPACE, AccessToken=access)
    inner = login(INNER_SPACE)
    assert inner["AuthenticationResult"]["AccessToken"], (
        f"the accepted password with an inner space does not sign in: {sorted(inner)!r}"
    )
    replaced = _client_error(lambda: login(ORIGINAL))
    assert replaced == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the replaced password was answered with {replaced!r}"
    )

    got = _client_error(lambda: idp.change_password(
        PreviousPassword=INNER_SPACE, ProposedPassword=LEADING_SPACE, AccessToken=access))
    assert got == ("InvalidParameterException",
                   "1 validation error detected: Value at 'proposedPassword' failed to satisfy "
                   "constraint: Member must satisfy regular expression pattern: ^[\\S]+.*[\\S]+$"), (
        f"a proposed password starting with a space was answered with {got!r}"
    )
    kept = login(INNER_SPACE)
    assert kept["AuthenticationResult"]["AccessToken"], (
        f"the current password stopped signing in after the refused change: {sorted(kept)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
