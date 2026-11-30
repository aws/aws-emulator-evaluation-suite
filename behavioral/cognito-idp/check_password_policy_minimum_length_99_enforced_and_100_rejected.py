"""password-policy-minimum-length-99-enforced-and-100-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-policy-minimum-length-99-enforced-and-100-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _policy(length: int) -> dict:
    return {"PasswordPolicy": {
        "MinimumLength": length, "RequireUppercase": False, "RequireLowercase": False,
        "RequireNumbers": False, "RequireSymbols": False,
    }}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A pool whose password policy demands the ceiling of 99 characters refuses a 98-character
    password and signs in with a 99-character one; a MinimumLength of 100 is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-minlen-"), UserPoolTags={"sim2real": CHECK},
        Policies=_policy(99),
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    stored = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
    assert stored["MinimumLength"] == 99, f"stored MinimumLength {stored['MinimumLength']!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-minlen-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("sim2real-minlen-u-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    short = "w" * 98
    code, msg = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=short, Permanent=True))
    assert (code, msg) == (
        "InvalidPasswordException",
        "Password does not conform to policy: Password not long enough",
    ), f"a 98-character password under MinimumLength 99 gave {(code, msg)!r}"

    enough = "w" * 99
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=enough,
                                Permanent=True)
    signed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": enough},
    ).get("AuthenticationResult") or {}
    assert "AccessToken" in signed, f"the 99-character password did not sign in: {signed!r}"
    code, msg = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": short},
    ))
    assert (code, msg) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the refused 98-character password signed in or failed oddly: {(code, msg)!r}"
    )

    code, msg = _refusal(lambda: idp.update_user_pool(UserPoolId=pool_id, Policies=_policy(100)))
    assert (code, msg) == (
        "InvalidParameterException",
        "1 validation error detected: Value '100' at 'policies.passwordPolicy.minimumLength' "
        "failed to satisfy constraint: Member must have value less than or equal to 99",
    ), f"MinimumLength 100 gave {(code, msg)!r}"
    kept = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
    assert kept["MinimumLength"] == 99, (
        f"after the refused update MinimumLength reads {kept['MinimumLength']!r}, expected 99"
    )

    # The identical update at the ceiling is accepted.
    idp.update_user_pool(UserPoolId=pool_id, Policies=_policy(99))
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": enough},
    ).get("AuthenticationResult") or {}
    assert "AccessToken" in again, f"sign-in failed after the accepted update: {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
