"""admin-create-user-temporary-password-longer-than-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-create-user-temporary-password-longer-than-256-characters-rejected"
GROUP = "password-bounds"
SERVICES = ["cognito-idp"]


def _temp(n: int) -> str:
    """A policy-conforming temporary password exactly ``n`` characters long."""
    head = "Tz4$pR"
    return head + "q" * (n - len(head))


def _err(fn) -> tuple[str, str]:
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {out!r}")


def _undo(fn, *missing: str):
    def go() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """AdminCreateUser refuses a 257-character TemporaryPassword and creates no user; the same
    username with a 256-character one is created and that password opens NEW_PASSWORD_REQUIRED.
    """
    cip = ctx.client("cognito-idp")
    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tmppw-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool_id: cip.delete_user_pool(UserPoolId=p),
                         "ResourceNotFoundException"))

    client_id = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-tmppw-client",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda p=pool_id, c=client_id: cip.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))

    name = ctx.unique_name("sim2real-tmppw-u-")
    ctx.on_cleanup(_undo(lambda p=pool_id, u=name: cip.admin_delete_user(UserPoolId=p, Username=u),
                         "UserNotFoundException", "ResourceNotFoundException"))

    refused = _err(lambda: cip.admin_create_user(
        UserPoolId=pool_id, Username=name, TemporaryPassword=_temp(257), MessageAction="SUPPRESS"))
    assert refused == ("InvalidParameterException",
                       "1 validation error detected: Value at 'temporaryPassword' failed to satisfy "
                       "constraint: Member must have length less than or equal to 256"), (
        f"a 257-character TemporaryPassword was answered with {refused!r}"
    )
    lookup = _err(lambda: cip.admin_get_user(UserPoolId=pool_id, Username=name))
    assert lookup == ("UserNotFoundException", "User does not exist."), (
        f"after the refused create, reading the user gave {lookup!r}"
    )

    created = cip.admin_create_user(
        UserPoolId=pool_id, Username=name, TemporaryPassword=_temp(256), MessageAction="SUPPRESS",
    )["User"]
    assert created["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
        f"a user created with a temporary password has status {created['UserStatus']!r}"
    )

    started = cip.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": _temp(256)},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"the 256-character temporary password led to challenge {started.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in started, (
        "tokens were issued while the temporary password still had to be replaced"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
