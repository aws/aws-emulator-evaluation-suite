"""password-history-of-24-frees-the-25th-oldest-password."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "password-history-of-24-frees-the-25th-oldest-password"
GROUP = "password-history"
SERVICES = ["cognito-idp"]

_HISTORY = 24
_REUSED = "Password has previously been used"
_BAD_LOGIN = "Incorrect username or password."


def _password(n: int) -> str:
    """The n-th password the user rotates through; each meets the pool's character rules."""
    return f"Rotation#{n:02d}Kq"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the named not-found codes raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sign_in(idp, client_id: str, user: str, password: str) -> dict:
    return idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A pool remembering 24 passwords refuses the 24th most recent one as previously used, and
    accepts it again once one more rotation pushes it to 25th, while the window's next member
    stays refused; sign-in follows each password the pool accepted and none it refused."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-pwwindow-"),
        Policies={"PasswordPolicy": {
            "MinimumLength": 8, "RequireUppercase": True, "RequireLowercase": True,
            "RequireNumbers": True, "RequireSymbols": True, "PasswordHistorySize": _HISTORY,
        }},
        UserPoolTags={"sim2real": "password-window"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    stored = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Policies"]["PasswordPolicy"]
    assert stored.get("PasswordHistorySize") == _HISTORY, (
        f"the pool stored PasswordHistorySize {stored.get('PasswordHistorySize')!r}, "
        f"expected {_HISTORY}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="password-window", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "window-user"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    for n in range(1, _HISTORY + 1):
        idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_password(n),
                                    Permanent=True)

    # The window now holds passwords 1..24, the oldest of them at its edge.
    refused = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=_password(1), Permanent=True))
    assert refused == ("PasswordHistoryPolicyViolationException", _REUSED), (
        f"reusing the 24th most recent password gave {refused!r}, expected "
        f"('PasswordHistoryPolicyViolationException', {_REUSED!r})"
    )
    current = _sign_in(idp, client_id, user, _password(_HISTORY))
    assert "AccessToken" in current.get("AuthenticationResult", {}), (
        f"after the refused reuse the current password must still sign in; got keys "
        f"{sorted(current)!r}"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=user,
                                Password=_password(_HISTORY + 1), Permanent=True)
    still_held = _refusal(lambda: idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=_password(2), Permanent=True))
    assert still_held == ("PasswordHistoryPolicyViolationException", _REUSED), (
        f"password 2, now the 24th most recent, gave {still_held!r}, expected "
        f"('PasswordHistoryPolicyViolationException', {_REUSED!r})"
    )

    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_password(1),
                                Permanent=True)
    freed = _sign_in(idp, client_id, user, _password(1))
    assert "AccessToken" in freed.get("AuthenticationResult", {}), (
        f"password 1, accepted again as the 25th most recent, must sign in; got keys "
        f"{sorted(freed)!r}"
    )
    replaced = _refusal(lambda: _sign_in(idp, client_id, user, _password(_HISTORY + 1)))
    assert replaced == ("NotAuthorizedException", _BAD_LOGIN), (
        f"the replaced password 25 must no longer sign in; got {replaced!r}, expected "
        f"('NotAuthorizedException', {_BAD_LOGIN!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
