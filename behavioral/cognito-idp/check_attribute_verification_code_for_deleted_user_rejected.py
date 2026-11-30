"""attribute-verification-code-for-deleted-user-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attribute-verification-code-for-deleted-user-rejected"
GROUP = "attribute-verification"
SERVICES = ["cognito-idp"]

_PASSWORD = "Rk4$wN8!zQe2uYb"
_MAILBOX = "success@simulator.amazonses.com"


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _member(ctx, idp, pool_id: str, client_id: str, label: str) -> tuple[str, str]:
    """A confirmed user with an unverified email, signed in; returns (username, access token)."""
    username = ctx.unique_name(f"sim2real-{label}-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": _MAILBOX},
                        {"Name": "email_verified", "Value": "false"}],
    )
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_PASSWORD,
                                Permanent=True)
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]
    return username, token


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """An access token whose user was deleted is refused by GetUserAttributeVerificationCode with
    UserNotFoundException, while a live user's token in the same pool gets an email code sent.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attr-code-"),
        AutoVerifiedAttributes=["email"],
        UserPoolTags={"sim2real": "attribute-code-deleted-user"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-attr-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    kept_user, kept_token = _member(ctx, idp, pool_id, client_id, "attr-kept")
    gone_user, gone_token = _member(ctx, idp, pool_id, client_id, "attr-gone")

    sent = idp.get_user_attribute_verification_code(AccessToken=kept_token, AttributeName="email")
    details = sent["CodeDeliveryDetails"]
    assert (details["DeliveryMedium"], details["AttributeName"]) == ("EMAIL", "email"), (
        f"a live user's code went out as {details!r}"
    )
    local, domain = _MAILBOX.split("@")
    masked = f"{local[0]}***@{domain[0]}***"
    assert details["Destination"] == masked, (
        f"the delivery destination should be the masked mailbox {masked!r}, "
        f"got {details['Destination']!r}"
    )

    idp.admin_delete_user(UserPoolId=pool_id, Username=gone_user)
    gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=gone_user))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"reading the deleted user gave {gone!r}"
    )

    got = _refusal(lambda: idp.get_user_attribute_verification_code(
        AccessToken=gone_token, AttributeName="email"))
    assert got == ("UserNotFoundException", "User does not exist."), (
        f"requesting a code with the deleted user's token gave {got!r}"
    )

    kept = idp.get_user(AccessToken=kept_token)
    attrs = {a["Name"]: a["Value"] for a in kept["UserAttributes"]}
    assert (kept["Username"], attrs.get("email_verified")) == (kept_user, "false"), (
        f"the live user after sending a code: {kept['Username']!r} email_verified="
        f"{attrs.get('email_verified')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
