"""confirm-forgot-password-repeated-wrong-codes-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-forgot-password-repeated-wrong-codes-rejected"
GROUP = "password-recovery"
SERVICES = ["cognito-idp"]

_TAG = {"sim2real": "confirm-forgot-password-repeated-wrong-codes-rejected"}
_PASSWORD = "Ub6#kZ2q!Wm9tRs4"
_NEW_PASSWORD = "Jc3!pV8x#Nd5yHq1"
_MAILBOX = "success@simulator.amazonses.com"
_MAX_WRONG = 10
_MISMATCH = ("CodeMismatchException", "Invalid verification code provided, please try again.")
_BLOCKED = ("LimitExceededException", "Attempt limit exceeded, please try after some time.")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Wrong ConfirmForgotPassword codes are refused as a mismatch until any temporary attempt block,
    which answers LimitExceededException; none of them changes the password."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-recover-"),
        AutoVerifiedAttributes=["email"],
        AccountRecoverySetting={"RecoveryMechanisms": [{"Name": "verified_email", "Priority": 1}]},
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags=_TAG,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-recover-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-u-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "true"}],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)

    def sign_in(password):
        return idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                                 AuthParameters={"USERNAME": username, "PASSWORD": password})

    assert "AuthenticationResult" in sign_in(_PASSWORD), "the user could not sign in at first"

    sent = idp.forgot_password(ClientId=client_id, Username=username)["CodeDeliveryDetails"]
    assert (sent["DeliveryMedium"], sent["AttributeName"]) == ("EMAIL", "email"), (
        f"ForgotPassword delivered through {sent!r}")

    def wrong_code():
        return _refusal(lambda: idp.confirm_forgot_password(
            ClientId=client_id, Username=username, ConfirmationCode="000000",
            Password=_NEW_PASSWORD))

    # The guide documents a temporary block after repeated failures but no attempt count, so the
    # count is not graded: each answer is a mismatch until a block, which has its own answer. A wrong
    # code can never become valid, and the real code reaches only a mailbox the caller cannot read,
    # so the unchanged password, not a successful reset, is the control.
    answers = [wrong_code()]
    assert answers[0] == _MISMATCH, f"the first wrong code answered {answers[0]!r}"
    while len(answers) < _MAX_WRONG and answers[-1] == _MISMATCH:
        answers.append(wrong_code())
    if answers[-1] != _MISMATCH:
        assert answers[-1] == _BLOCKED, f"wrong codes answered {answers!r}"

    assert "AuthenticationResult" in sign_in(_PASSWORD), (
        "the original password stopped working after the refused resets")
    got = _refusal(lambda: sign_in(_NEW_PASSWORD))
    assert got == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the never-confirmed password answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
