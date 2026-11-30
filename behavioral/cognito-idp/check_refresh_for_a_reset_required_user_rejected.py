"""refresh-for-a-reset-required-user-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-for-a-reset-required-user-rejected"
GROUP = "token-refresh"
SERVICES = ["cognito-idp"]

_MAILBOX = "success@simulator.amazonses.com"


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """After an administrator resets a user's password, that user's refresh token no longer
    exchanges (InvalidParameterException, password reset required) until a permanent password is
    set, while another user's refresh token from the same client keeps working.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rfreset-"),
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="session-keeper",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    password = "Keep-Session-Pass-5m"
    refresh = {}
    for username in ("paulo.santos", "mary.major"):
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
        refresh[username] = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
        )["AuthenticationResult"]["RefreshToken"]

    def exchange(username: str):
        return lambda: idp.get_tokens_from_refresh_token(
            RefreshToken=refresh[username], ClientId=client_id
        )

    def owner(result: dict) -> str:
        return idp.get_user(AccessToken=result["AuthenticationResult"]["AccessToken"])["Username"]

    # positive control: the token exchanges for its owner while the user is CONFIRMED
    who = owner(exchange("paulo.santos")())
    assert who == "paulo.santos", f"the refreshed tokens resolved to {who!r}"

    idp.admin_reset_user_password(UserPoolId=pool_id, Username="paulo.santos")
    status = idp.admin_get_user(UserPoolId=pool_id, Username="paulo.santos")["UserStatus"]
    assert status == "RESET_REQUIRED", f"after the admin reset the user is {status!r}"

    refused = _refusal(exchange("paulo.santos"))
    expected = ("InvalidParameterException", "Password reset required for the user")
    assert refused == expected, (
        f"refreshing for a RESET_REQUIRED user answered {refused!r}, expected {expected!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username="paulo.santos")["UserStatus"]
    assert status == "RESET_REQUIRED", f"the refused exchange moved the user to {status!r}"

    sibling = owner(exchange("mary.major")())
    assert sibling == "mary.major", f"the other user's refreshed tokens resolved to {sibling!r}"

    # restore: a permanent password makes the same refresh token exchange again
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username="paulo.santos", Password=password, Permanent=True
    )
    who = owner(exchange("paulo.santos")())
    assert who == "paulo.santos", f"after the restore the refreshed tokens resolved to {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
