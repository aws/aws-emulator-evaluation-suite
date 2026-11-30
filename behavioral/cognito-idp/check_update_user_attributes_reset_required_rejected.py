"""update-user-attributes-reset-required-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-reset-required-rejected"
GROUP = "self-service-attributes"
SERVICES = ["cognito-idp"]

_SECRET = "Qx7-tamarind-Lantern9"
_MAILBOX = "success@simulator.amazonses.com"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _attr(idp, pool_id: str, username: str, name: str):
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get(name)


def _sign_in(idp, pool_id: str, client_id: str, username: str) -> str:
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
    )
    assert "AuthenticationResult" in out, f"sign-in returned a challenge instead of tokens: {out!r}"
    return out["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """An access token minted before AdminResetUserPassword cannot change the user's own attributes
    while the user is RESET_REQUIRED; the stored value is untouched and a fresh sign-in after the
    password is set again can make the identical change."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uua-reset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="attr-editor",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("member-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": _MAILBOX},
            {"Name": "email_verified", "Value": "true"},
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    token = _sign_in(idp, pool_id, client_id, username)

    # Positive control: the same token edits the user's own profile while CONFIRMED.
    idp.update_user_attributes(AccessToken=token, UserAttributes=[{"Name": "name", "Value": "Jane Doe"}])
    before = _attr(idp, pool_id, username, "name")
    assert before == "Jane Doe", f"name after the confirmed user's own update was {before!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=username)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "RESET_REQUIRED", f"status after AdminResetUserPassword was {status!r}"

    refused = _refusal(lambda: idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "name", "Value": "Mary Major"}]))
    assert refused == ("PasswordResetRequiredException", "Password reset required for the user"), (
        f"UpdateUserAttributes for a RESET_REQUIRED user answered {refused!r}"
    )

    kept = _attr(idp, pool_id, username, "name")
    assert kept == "Jane Doe", f"the refused update still changed name to {kept!r}"

    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"status after AdminSetUserPassword(Permanent) was {status!r}"

    fresh = _sign_in(idp, pool_id, client_id, username)
    idp.update_user_attributes(AccessToken=fresh, UserAttributes=[{"Name": "name", "Value": "Mary Major"}])
    after = _attr(idp, pool_id, username, "name")
    assert after == "Mary Major", f"name after the restored user's update was {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
