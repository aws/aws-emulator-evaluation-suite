"""global-sign-out-token-of-reregistered-unconfirmed-username-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-sign-out-token-of-reregistered-unconfirmed-username-rejected"
GROUP = "token-authorization"
SERVICES = ["cognito-idp"]

_PASSPHRASE = "Gso-succ3ssor-pw"


def _drop(delete, *absent_codes: str):
    """A teardown calling ``delete``; any error but ``absent_codes`` propagates."""

    def _go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _rejection(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; raises when ``fn`` succeeds."""
    try:
        value = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, got a successful answer {value!r}")


def _tokens(idp, pool_id: str, app_id: str, name: str) -> dict:
    reply = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": _PASSPHRASE},
    )
    assert "AuthenticationResult" in reply, f"password sign-in did not issue tokens: {reply!r}"
    return reply["AuthenticationResult"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GlobalSignOut with a token minted before its username was deleted and re-registered,
    unconfirmed, is refused as UserNotConfirmedException; once confirmed, the new user's own token
    signs out and its access and refresh tokens are then refused.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gso-rereg-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8, "RequireUppercase": False,
                                     "RequireLowercase": False, "RequireNumbers": False,
                                     "RequireSymbols": False}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sign-out-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app_id),
        "ResourceNotFoundException",
    ))

    name = ctx.unique_name("leaver-")
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=name),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_PASSPHRASE, Permanent=True)
    predecessor = _tokens(idp, pool_id, app_id, name)
    assert idp.get_user(AccessToken=predecessor["AccessToken"])["Username"] == name, (
        "the predecessor's fresh access token did not authorize GetUser"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username=name)
    idp.sign_up(ClientId=app_id, Username=name, Password=_PASSPHRASE)

    refused = _rejection(lambda: idp.global_sign_out(AccessToken=predecessor["AccessToken"]))
    assert refused == ("UserNotConfirmedException", "User is not confirmed."), (
        f"GlobalSignOut with a token whose username an unconfirmed user now holds answered {refused!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=name)["UserStatus"]
    assert status == "UNCONFIRMED", f"after the refused sign-out the new user is {status!r}"

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=name)
    successor = _tokens(idp, pool_id, app_id, name)
    assert idp.get_user(AccessToken=successor["AccessToken"])["Username"] == name, (
        "the confirmed successor's access token did not authorize GetUser"
    )

    idp.global_sign_out(AccessToken=successor["AccessToken"])

    revoked = _rejection(lambda: idp.get_user(AccessToken=successor["AccessToken"]))
    assert revoked == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser with an access token after GlobalSignOut answered {revoked!r}"
    )
    refresh = _rejection(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": successor["RefreshToken"]},
    ))
    assert refresh == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing with a refresh token after GlobalSignOut answered {refresh!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
