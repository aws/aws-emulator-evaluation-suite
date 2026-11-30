"""verify-user-attribute-after-admin-password-reset-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-after-admin-password-reset-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_WRONG_CODE = "000000"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only when the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(answer)!r}")


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A signed-in user whose password an administrator resets cannot submit an attribute code:
    VerifyUserAttribute answers PasswordResetRequiredException until the password is set again,
    while a user left alone reaches the code check with the same request.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-verifyreset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="profile-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    password = "Attr-Reset-Pass-7q"
    tokens = {}
    for username in ("jane.doe", "john.doe"):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": _MAILBOX},
                {"Name": "email_verified", "Value": "true"},
            ],
        )
        ctx.on_cleanup(
            _teardown(
                lambda u=username: idp.admin_delete_user(UserPoolId=pool_id, Username=u),
                "UserNotFoundException",
                "ResourceNotFoundException",
            )
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=password, Permanent=True
        )
        tokens[username] = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]["AccessToken"]

    def verify(username: str):
        return lambda: idp.verify_user_attribute(
            AccessToken=tokens[username], AttributeName="email", Code=_WRONG_CODE
        )

    # with no code outstanding, a confirmed user's submission reaches the code check
    code_check = ("ExpiredCodeException", "Invalid code provided, please request a code again.")
    control = _refusal(verify("john.doe"))
    assert control == code_check, f"the untouched user's submission answered {control!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username="jane.doe")
    status = _status(idp, pool_id, "jane.doe")
    assert status == "RESET_REQUIRED", f"after the admin reset the user is {status!r}"

    refused = _refusal(verify("jane.doe"))
    expected = ("PasswordResetRequiredException", "Password reset required for the user")
    assert refused == expected, (
        f"VerifyUserAttribute for a RESET_REQUIRED user answered {refused!r}, expected {expected!r}"
    )
    status = _status(idp, pool_id, "jane.doe")
    assert status == "RESET_REQUIRED", f"the refused call moved the user to {status!r}"
    again = _refusal(verify("john.doe"))
    assert again == code_check, f"the untouched user's submission now answered {again!r}"

    # restore: a permanent password returns the user to CONFIRMED, and the same token and
    # request reach the code check again
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username="jane.doe", Password=password, Permanent=True
    )
    status = _status(idp, pool_id, "jane.doe")
    assert status == "CONFIRMED", f"after a permanent password the user is {status!r}"
    restored = _refusal(verify("jane.doe"))
    assert restored == code_check, (
        f"after the restore VerifyUserAttribute answered {restored!r}, expected {code_check!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
