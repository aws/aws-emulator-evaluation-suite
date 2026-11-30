"""revoke-token-outside-token-alphabet-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "revoke-token-outside-token-alphabet-rejected"
GROUP = "token-revocation"
SERVICES = ["cognito-idp"]

_SECRET = "Harbor#Lantern-7731"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """RevokeToken refuses a token holding a character outside [A-Za-z0-9-_=.] and leaves the
    session usable; the same refresh token sent as issued is revoked and stops refreshing.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-revoke-chars-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-revoke-app-"),
        GenerateSecret=False,
        EnableTokenRevocation=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    user = ctx.unique_name("sim2real-revoke-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user), "UserNotFoundException"
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET, Permanent=True)
    session = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET},
    )["AuthenticationResult"]
    refresh = session["RefreshToken"]

    def refresh_session():
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
            AuthParameters={"REFRESH_TOKEN": refresh},
        )

    code, message = _refusal(lambda: idp.revoke_token(Token=refresh + "!", ClientId=client_id))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'token' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [A-Za-z0-9-_=.]+",
    ), f"a token ending in '!' gave {code!r} / {message!r}"

    renewed = refresh_session()["AuthenticationResult"]
    assert renewed.get("AccessToken") and renewed.get("IdToken"), (
        f"the refresh token stopped working after the refused revoke: keys {sorted(renewed)!r}"
    )

    idp.revoke_token(Token=refresh, ClientId=client_id)
    revoked = _refusal(refresh_session)
    assert revoked == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing after the accepted revoke gave {revoked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
