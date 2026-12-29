"""admin-only-recovery-password-reset-rejected-while-sign-up-codes-still-deliver."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-only-recovery-password-reset-rejected-while-sign-up-codes-still-deliver"
GROUP = "account-recovery"
SERVICES = ["cognito-idp"]

_FIRST_SECRET = "Recover-Only-0ne!"
_SECOND_SECRET = "Set-By-Admin-2wo!"
_MAILBOX = "member@example.com"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _pool_with_recovery(ctx, idp, label: str, mechanism: str) -> tuple[str, str]:
    """A pool that auto-verifies email and recovers through ``mechanism``; (pool id, client id)."""
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name(f"sim2real-recovery-{label}-"),
        AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": mechanism, "Priority": 1}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool answered a pool id of {len(pool_id)} characters, not <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="recovery-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient answered a client id of {len(client_id)} characters off [\\w+]{{1,128}}"
    )
    return pool_id, client_id


def _confirmed_member(idp, pool_id: str, username: str) -> None:
    """A confirmed user with a verified email and a permanent password, created without mail."""
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username,
                                Password=_FIRST_SECRET, Permanent=True)


def _sign_in(idp, client_id: str, username: str, secret: str) -> dict:
    return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                             AuthParameters={"USERNAME": username, "PASSWORD": secret})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Under admin_only recovery ForgotPassword and AdminResetUserPassword, which a verified_email
    pool accepts, answer NotAuthorizedException and change nothing, while SignUp and
    ResendConfirmationCode still email codes.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/managing-users-passwords.html
    """
    idp = ctx.client("cognito-idp")
    locked_pool, locked_client = _pool_with_recovery(ctx, idp, "adminonly", "admin_only")
    open_pool, open_client = _pool_with_recovery(ctx, idp, "email", "verified_email")
    member = "recovery-member"
    _confirmed_member(idp, locked_pool, member)
    _confirmed_member(idp, open_pool, member)

    control = idp.forgot_password(ClientId=open_client, Username=member)["CodeDeliveryDetails"]
    assert (control.get("DeliveryMedium"), control.get("AttributeName")) == ("EMAIL", "email"), (
        f"ForgotPassword in the verified_email pool delivered {control!r}, expected an EMAIL code"
    )
    idp.admin_reset_user_password(UserPoolId=open_pool, Username=member)
    status = idp.admin_get_user(UserPoolId=open_pool, Username=member)["UserStatus"]
    assert status == "RESET_REQUIRED", (
        f"AdminResetUserPassword in the verified_email pool left the user {status!r}, "
        "expected RESET_REQUIRED"
    )
    idp.admin_set_user_password(UserPoolId=open_pool, Username=member,
                                Password=_FIRST_SECRET, Permanent=True)
    status = idp.admin_get_user(UserPoolId=open_pool, Username=member)["UserStatus"]
    assert status == "CONFIRMED", (
        f"a permanent password set after the reset left the user {status!r}, expected CONFIRMED"
    )

    got = _refusal(lambda: idp.forgot_password(ClientId=locked_client, Username=member))
    assert got == ("NotAuthorizedException", "Contact administrator to reset password."), (
        f"ForgotPassword under admin_only answered {got!r}"
    )
    got = _refusal(lambda: idp.admin_reset_user_password(UserPoolId=locked_pool, Username=member))
    assert got == ("NotAuthorizedException",
                   "This userpool does not have password recovery mechanism, "
                   "the administrator must set a new password."), (
        f"AdminResetUserPassword under admin_only answered {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=locked_pool, Username=member)["UserStatus"]
    assert status == "CONFIRMED", f"the refused resets left the user {status!r}, expected CONFIRMED"
    tokens = _sign_in(idp, locked_client, member, _FIRST_SECRET).get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), (
        f"the original password no longer signs in after the refused resets: {sorted(tokens)!r}"
    )

    idp.admin_set_user_password(UserPoolId=locked_pool, Username=member,
                                Password=_SECOND_SECRET, Permanent=True)
    tokens = _sign_in(idp, locked_client, member, _SECOND_SECRET).get("AuthenticationResult") or {}
    assert tokens.get("AccessToken"), (
        f"the password an administrator set does not sign in: {sorted(tokens)!r}"
    )
    got = _refusal(lambda: _sign_in(idp, locked_client, member, _FIRST_SECRET))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the replaced password answered {got!r}"
    )

    newcomer = "recovery-newcomer"
    signed = idp.sign_up(ClientId=locked_client, Username=newcomer, Password=_FIRST_SECRET,
                         UserAttributes=[{"Name": "email", "Value": _MAILBOX}])
    delivery = signed.get("CodeDeliveryDetails") or {}
    assert signed["UserConfirmed"] is False and delivery.get("DeliveryMedium") == "EMAIL", (
        f"SignUp under admin_only answered UserConfirmed={signed['UserConfirmed']!r} with "
        f"delivery {delivery!r}, expected an unconfirmed user and an EMAIL code"
    )
    resent = idp.resend_confirmation_code(ClientId=locked_client, Username=newcomer)
    assert (resent["CodeDeliveryDetails"].get("DeliveryMedium"),
            resent["CodeDeliveryDetails"].get("AttributeName")) == ("EMAIL", "email"), (
        f"ResendConfirmationCode under admin_only delivered {resent['CodeDeliveryDetails']!r}"
    )
    got = _refusal(lambda: idp.confirm_sign_up(ClientId=locked_client, Username=newcomer,
                                               ConfirmationCode="000000"))
    assert got == ("CodeMismatchException",
                   "Invalid verification code provided, please try again."), (
        f"ConfirmSignUp with a code never sent answered {got!r}"
    )
    status = idp.admin_get_user(UserPoolId=locked_pool, Username=newcomer)["UserStatus"]
    assert status == "UNCONFIRMED", f"a refused confirmation left the newcomer {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
