"""verify-user-attribute-without-an-issued-code-rejected-as-expired."""
from __future__ import annotations

import os

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-without-an-issued-code-rejected-as-expired"
GROUP = "attribute-verification"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"
_GUESS = "246810"


def _refusal(fn):
    """(code, message) of the refused call; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {got.get('ResponseMetadata', {}).get('HTTPStatusCode')!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _attrs(idp, token) -> dict:
    return {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=token)["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """VerifyUserAttribute with no verification code outstanding reports the code as expired and leaves
    the email unverified; once a code is issued the same guess is a mismatch instead.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrverify-"),
        AutoVerifiedAttributes=["email"],
        UserPoolTags={"sim2real": "verify-attribute-no-code"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName="attr-verify-app", ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    member, password = "richard.roe", "Attr-Verify!" + os.urandom(4).hex()
    idp.admin_create_user(
        UserPoolId=pool, Username=member, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
    )
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=password, Permanent=True)
    token = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": member, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]

    before = _attrs(idp, token)
    assert before.get("email") == _MAILBOX, f"email attribute read back as {before.get('email')!r}"
    assert before.get("email_verified", "false") == "false", (
        f"an admin-created email started verified: {before.get('email_verified')!r}"
    )

    got = _refusal(lambda: idp.verify_user_attribute(AccessToken=token, AttributeName="email", Code=_GUESS))
    assert got == ("ExpiredCodeException", "Invalid code provided, please request a code again."), (
        f"verifying email with no code ever issued gave {got!r}"
    )
    after = _attrs(idp, token)
    assert after.get("email_verified", "false") == "false", (
        f"a refused verification marked the email verified: {after.get('email_verified')!r}"
    )

    sent = idp.get_user_attribute_verification_code(AccessToken=token, AttributeName="email")
    delivery = sent["CodeDeliveryDetails"]
    assert (delivery.get("DeliveryMedium"), delivery.get("AttributeName")) == ("EMAIL", "email"), (
        f"verification code delivery was {delivery!r}, expected EMAIL for email"
    )

    got = _refusal(lambda: idp.verify_user_attribute(AccessToken=token, AttributeName="email", Code=_GUESS))
    assert got == ("CodeMismatchException", "Invalid verification code provided, please try again."), (
        f"the same guess with a code outstanding gave {got!r}"
    )
    final = _attrs(idp, token)
    assert final.get("email_verified", "false") == "false", (
        f"a mismatched code marked the email verified: {final.get('email_verified')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
