"""verify-user-attribute-invalid-parameter-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-invalid-parameter-rejected"
GROUP = "attribute-verification"
SERVICES = ["cognito-idp"]

_PASSWORD = "Wd3&harbor-Lilac"
_USER = "verifying-user"
_CODE = "482913"
_NO_CODE = ("ExpiredCodeException", "Invalid code provided, please request a code again.")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that returns only on the resource's own not-found codes and raises otherwise."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _attributes(idp, pool_id: str) -> dict:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=_USER)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """VerifyUserAttribute for phone_number on a user with no phone number is refused with
    InvalidParameterException; once the user has one, the same request reaches the code check.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-verattr-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="verattr-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=_USER,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": "success@simulator.amazonses.com"}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_USER, Password=_PASSWORD, Permanent=True
    )
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _USER, "PASSWORD": _PASSWORD},
    )["AuthenticationResult"]["AccessToken"]

    def verify(attribute: str):
        return idp.verify_user_attribute(AccessToken=token, AttributeName=attribute, Code=_CODE)

    control = _refusal(lambda: verify("email"))
    assert control == _NO_CODE, f"verifying the email the user has answered {control!r}"

    got = _refusal(lambda: verify("phone_number"))
    assert got == (
        "InvalidParameterException",
        "Unable to verify attribute: phone_number no value set to verify",
    ), f"verifying a phone number the user lacks answered {got!r}"
    attrs = _attributes(idp, pool_id)
    assert "phone_number" not in attrs and "phone_number_verified" not in attrs, (
        f"the refused verification left phone attributes: {sorted(attrs)!r}"
    )

    idp.admin_update_user_attributes(
        UserPoolId=pool_id,
        Username=_USER,
        UserAttributes=[{"Name": "phone_number", "Value": "+14255550123"}],
    )
    attrs = _attributes(idp, pool_id)
    assert attrs.get("phone_number") == "+14255550123", (
        f"the added phone number reads back as {attrs.get('phone_number')!r}"
    )
    restored = _refusal(lambda: verify("phone_number"))
    assert restored == _NO_CODE, (
        f"verifying the phone number once set answered {restored!r}"
    )
    attrs = _attributes(idp, pool_id)
    assert attrs.get("phone_number_verified") != "true", (
        f"a code never sent verified the phone number: {attrs.get('phone_number_verified')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
