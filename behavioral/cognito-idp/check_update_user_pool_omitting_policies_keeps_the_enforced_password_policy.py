"""update-user-pool-omitting-policies-keeps-the-enforced-password-policy."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-pool-omitting-policies-keeps-the-enforced-password-policy"
GROUP = "password-policy"
SERVICES = ["cognito-idp"]

# Ten characters with every class: below the custom MinimumLength of 12.
_SHORT_SYMBOL = "Shrt9pw#Ok"
# Long enough for the custom policy, with no symbol.
_LONG_PLAIN = "Lengthwise1234"
_OTHER_PLAIN = "Crosswise56789"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded: {sorted(got)!r}")


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An UpdateUserPool that omits Policies leaves the custom password policy stored and enforced:
    a short password is still refused and a long symbol-free one is still accepted and signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_tags = {"sim2real": CHECK}
    custom = {
        "MinimumLength": 12,
        "RequireUppercase": True,
        "RequireLowercase": True,
        "RequireNumbers": True,
        "RequireSymbols": False,
    }
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-polkeep-"),
        UserPoolTier="LITE",
        Policies={"PasswordPolicy": custom},
        UserPoolTags=pool_tags,
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-behav-polkeep-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    username = ctx.unique_name("sim2real-behav-polkeep-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")

    def set_password(pw: str):
        return idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=pw, Permanent=True
        )

    def signs_in_as(pw: str) -> str:
        tokens = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": pw},
        )["AuthenticationResult"]
        return idp.get_user(AccessToken=tokens["AccessToken"])["Username"]

    def stored_policy() -> dict:
        policy = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
        return {k: policy.get(k) for k in custom}

    too_short = (
        "InvalidPasswordException",
        "Password does not conform to policy: Password not long enough",
    )
    got = _refusal(lambda: set_password(_SHORT_SYMBOL))
    assert got == too_short, f"a 10-character password under MinimumLength 12 answered {got!r}"
    set_password(_LONG_PLAIN)
    who = signs_in_as(_LONG_PLAIN)
    assert who == username, f"the symbol-free password signed in as {who!r}"

    idp.update_user_pool(UserPoolId=pool_id, UserPoolTier="LITE", UserPoolTags=pool_tags)
    seen = stored_policy()
    assert seen == custom, f"after an update omitting Policies the policy reads {seen!r}, expected {custom!r}"

    got = _refusal(lambda: set_password(_SHORT_SYMBOL))
    assert got == too_short, f"the short password after the update answered {got!r}, expected {too_short!r}"
    who = signs_in_as(_LONG_PLAIN)
    assert who == username, f"the refused change replaced the stored password; sign-in gave {who!r}"

    set_password(_OTHER_PLAIN)
    who = signs_in_as(_OTHER_PLAIN)
    assert who == username, f"a second symbol-free password after the update signed in as {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
