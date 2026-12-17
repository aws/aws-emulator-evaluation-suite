"""get-user-token-of-reregistered-unconfirmed-username-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-token-of-reregistered-unconfirmed-username-rejected"
GROUP = "token-authorization"
SERVICES = ["cognito-idp"]

_SECRET = "Gu-reReg-9pass"
_RELAXED = {
    "PasswordPolicy": {
        "MinimumLength": 8,
        "RequireUppercase": False,
        "RequireLowercase": False,
        "RequireNumbers": False,
        "RequireSymbols": False,
    }
}


def _undo(action, *gone_codes: str):
    """Cleanup that runs ``action`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _refused(call) -> tuple:
    """(Code, Message) of the error ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _password_sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    assert "AuthenticationResult" in out, f"sign-in returned a challenge instead of tokens: {out!r}"
    return out["AuthenticationResult"]["AccessToken"]


def _given_name(profile: dict) -> str | None:
    return {a["Name"]: a["Value"] for a in profile["UserAttributes"]}.get("given_name")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetUser with a token minted before its username was deleted and signed up again, still
    unconfirmed, is refused as UserNotConfirmedException and reveals neither profile; once the new
    user is confirmed a fresh token reads only the new profile and the old token stays refused.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-gu-rereg-"),
        Policies=_RELAXED,
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="profile-reader",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = ctx.unique_name("reader-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Original"}],
    )
    ctx.on_cleanup(_undo(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True)
    old_token = _password_sign_in(idp, pool_id, client_id, username)

    before = idp.get_user(AccessToken=old_token)
    assert before["Username"] == username and _given_name(before) == "Original", (
        f"GetUser with a live token returned {before['Username']!r} / {_given_name(before)!r}"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    idp.sign_up(
        ClientId=client_id,
        Username=username,
        Password=_SECRET,
        UserAttributes=[{"Name": "given_name", "Value": "Successor"}],
    )

    got = _refused(lambda: idp.get_user(AccessToken=old_token))
    assert got == ("UserNotConfirmedException", "User is not confirmed."), (
        f"GetUser with the token of a username now held by an unconfirmed user answered {got!r}"
    )

    successor = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    successor_names = {a["Name"]: a["Value"] for a in successor["UserAttributes"]}
    assert successor["UserStatus"] == "UNCONFIRMED", (
        f"the re-registered user is {successor['UserStatus']!r} after the refused read, not UNCONFIRMED"
    )
    assert successor_names.get("given_name") == "Successor", (
        f"the re-registered user's given_name is {successor_names.get('given_name')!r}"
    )

    idp.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    fresh = idp.get_user(AccessToken=_password_sign_in(idp, pool_id, client_id, username))
    assert fresh["Username"] == username and _given_name(fresh) == "Successor", (
        f"GetUser with a token of the confirmed successor returned "
        f"{fresh['Username']!r} / {_given_name(fresh)!r}"
    )

    stale = _refused(lambda: idp.get_user(AccessToken=old_token))
    assert stale == ("NotAuthorizedException", "Invalid access token."), (
        f"GetUser with the predecessor's token after the successor was confirmed answered {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
