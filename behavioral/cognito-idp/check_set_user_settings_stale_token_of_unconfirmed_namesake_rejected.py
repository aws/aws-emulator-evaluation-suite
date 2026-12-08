"""set-user-settings-stale-token-of-unconfirmed-namesake-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "set-user-settings-stale-token-of-unconfirmed-namesake-rejected"
GROUP = "users"
SERVICES = ["cognito-idp"]

_JWT = r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _status(idp, pool_id: str, username: str) -> dict:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    return {"status": user["UserStatus"], "sub": attrs.get("sub"), "mfa": user.get("MFAOptions")}


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> str:
    """An access token for ``username`` from an admin password sign-in."""
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    assert re.fullmatch(_JWT, token), "the access token is not a three-part JWT"
    return token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An access token minted before its user was deleted cannot change MFA settings once the
    username is signed up again and left UNCONFIRMED; once confirmed, only the new user's token works.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uss-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), f"user pool id {pool_id!r}"

    # MFA must not be OFF, or the call is refused for the pool's configuration instead.
    idp.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="settings-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[a-z0-9]{20,32}", client_id), f"app client id has shape {client_id!r}"

    username = "settings-holder"
    password = "Pw1!" + secrets.token_hex(8) + "Q"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    token = _sign_in(idp, pool_id, client_id, username, password)

    control = idp.set_user_settings(AccessToken=token, MFAOptions=[])
    control.pop("ResponseMetadata", None)
    assert control == {}, f"SetUserSettings for the confirmed user returned {control!r}, expected {{}}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    signed_up = idp.sign_up(ClientId=client_id, Username=username, Password=password)
    assert signed_up["UserConfirmed"] is False, f"sign-up reported UserConfirmed={signed_up['UserConfirmed']!r}"
    new_sub = signed_up["UserSub"]
    assert re.fullmatch(_UUID, new_sub), f"UserSub has shape {new_sub!r}"

    refused = _refusal(lambda: idp.set_user_settings(AccessToken=token, MFAOptions=[]))
    assert refused == ("UserNotConfirmedException", "User is not confirmed.", 400), (
        f"SetUserSettings with a token whose username is now UNCONFIRMED gave {refused!r}"
    )

    seen = _status(idp, pool_id, username)
    assert seen == {"status": "UNCONFIRMED", "sub": new_sub, "mfa": None}, (
        f"after the refusal the re-registered user reads {seen!r}, expected UNCONFIRMED with sub "
        f"from sign-up and no MFA options"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    confirmed = _status(idp, pool_id, username)
    assert confirmed["status"] == "CONFIRMED", f"after AdminConfirmSignUp the user is {confirmed['status']!r}"

    # Once confirmed, the username resolves to the new user, whom the stale token never named.
    stale = _refusal(lambda: idp.set_user_settings(AccessToken=token, MFAOptions=[]))
    assert stale == ("NotAuthorizedException", "Invalid access token.", 400), (
        f"the stale token after the namesake was confirmed gave {stale!r}"
    )

    fresh = _sign_in(idp, pool_id, client_id, username, password)
    again = idp.set_user_settings(AccessToken=fresh, MFAOptions=[])
    again.pop("ResponseMetadata", None)
    assert again == {}, f"SetUserSettings with the confirmed user's own token returned {again!r}, expected {{}}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
