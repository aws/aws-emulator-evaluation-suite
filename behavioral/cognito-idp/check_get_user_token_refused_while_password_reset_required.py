"""get-user-token-refused-while-password-reset-required."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-user-token-refused-while-password-reset-required"
GROUP = "negative-classes"
SERVICES = ["cognito-idp"]

_SECRET = "Hv4#tPq9!wZx2mRb"
_RESET_MSG = "Password reset required for the user"


def _refusal(call):
    """(code, message) that ``call`` is refused with; a success raises naming what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop(undo, gone_code):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != gone_code:
                raise

    return run_undo


def _attrs(answer) -> dict:
    return {a["Name"]: a["Value"] for a in answer["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An access token minted before AdminResetUserPassword is refused by GetUser while the user is
    RESET_REQUIRED, another user's token keeps working, and a permanent password lifts the refusal.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminResetUserPassword.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GetUser.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-reset-getuser-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="reset-getuser-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    def sign_in(username: str) -> str:
        answer = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
        )
        assert "AuthenticationResult" in answer, f"sign-in for {username!r} answered {answer!r}"
        return answer["AuthenticationResult"]["AccessToken"]

    target, bystander = "reset-target", "bystander"
    mailbox = "success@simulator.amazonses.com"
    for name, extra in ((target, [{"Name": "email", "Value": mailbox},
                                  {"Name": "email_verified", "Value": "true"}]),
                        (bystander, [])):
        idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS",
                              UserAttributes=extra)
        idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=_SECRET,
                                    Permanent=True)

    old_token = sign_in(target)
    other_token = sign_in(bystander)
    before = idp.get_user(AccessToken=old_token)
    assert before["Username"] == target, f"GetUser before the reset named {before['Username']!r}"
    assert _attrs(before).get("email") == mailbox, f"attributes before the reset: {_attrs(before)!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username=target)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=target)["UserStatus"]
    assert status == "RESET_REQUIRED", f"after AdminResetUserPassword the user is {status!r}"

    got = _refusal(lambda: idp.get_user(AccessToken=old_token))
    assert got == ("PasswordResetRequiredException", _RESET_MSG), (
        f"GetUser with the reset user's earlier token answered {got!r}, expected "
        f"('PasswordResetRequiredException', {_RESET_MSG!r})"
    )

    still = idp.get_user(AccessToken=other_token)
    assert still["Username"] == bystander, (
        f"the untouched user's GetUser named {still['Username']!r}, expected {bystander!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=target, Password=_SECRET,
                                Permanent=True)
    status = idp.admin_get_user(UserPoolId=pool_id, Username=target)["UserStatus"]
    assert status == "CONFIRMED", f"after a permanent password the user is {status!r}"
    restored = idp.get_user(AccessToken=old_token)
    assert restored["Username"] == target, (
        f"GetUser with the earlier token after recovery named {restored['Username']!r}"
    )
    after = idp.get_user(AccessToken=sign_in(target))
    assert after["Username"] == target, f"GetUser after recovery named {after['Username']!r}"
    assert _attrs(after).get("email") == mailbox, f"attributes after recovery: {_attrs(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
