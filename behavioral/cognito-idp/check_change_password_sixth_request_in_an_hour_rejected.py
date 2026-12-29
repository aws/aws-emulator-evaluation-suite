"""change-password-sixth-request-in-an-hour-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-sixth-request-in-an-hour-rejected"
GROUP = "password-change-limits"
SERVICES = ["cognito-idp"]

_HOURLY_CHANGES = 5
_TAGS = {"sim2real": CHECK}
_CAPPED = ("LimitExceededException", "Attempt limit exceeded, please try after some time.")
_WRONG_PASSWORD = ("NotAuthorizedException", "Incorrect username or password.")


def _password(generation: int) -> str:
    """A distinct policy-compliant password for each step of the rotation."""
    return f"Rv{generation}#kQ8!mZ{generation}w"


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _sign_in(user_calls, client_id: str, username: str, password: str) -> dict:
    return user_calls.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )


def _new_user(idp, user_calls, pool_id: str, client_id: str, username: str) -> str:
    """Create ``username`` with a permanent first password and return its access token."""
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_password(0), Permanent=True
    )
    signed_in = _sign_in(user_calls, client_id, username, _password(0))
    return signed_in["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A signed-in user may change its password five times an hour; the sixth ChangePassword
    answers LimitExceededException and leaves the fifth password in force, while a second user
    in the same pool can still change its own.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    # The cap answers LimitExceededException, which the SDK would otherwise retry as a throttle.
    user_calls = ctx.client("cognito-idp", config=Config(retries={"total_max_attempts": 1}))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rotate-cap-"),
        DeletionProtection="INACTIVE",
        UserPoolTags=_TAGS,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-rotate-cap-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    capped = ctx.unique_name("sim2real-rotator-")
    token = _new_user(idp, user_calls, pool_id, client_id, capped)

    changed = 0
    refusal = None
    # Stop at the first refusal: one request past the documented hourly count is enough.
    for generation in range(1, _HOURLY_CHANGES + 2):
        try:
            user_calls.change_password(
                AccessToken=token,
                PreviousPassword=_password(generation - 1),
                ProposedPassword=_password(generation),
            )
        except ClientError as exc:
            refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        changed += 1
    assert changed == _HOURLY_CHANGES, (
        f"{changed} password change(s) were accepted before the refusal {refusal!r}"
    )
    assert refusal == _CAPPED, f"change number {_HOURLY_CHANGES + 1} answered {refusal!r}"

    in_force = _sign_in(user_calls, client_id, capped, _password(_HOURLY_CHANGES))
    assert in_force["AuthenticationResult"]["TokenType"] == "Bearer", (
        f"the fifth password did not sign in: {sorted(in_force)!r}"
    )
    refused_password = _refused(
        lambda: _sign_in(user_calls, client_id, capped, _password(_HOURLY_CHANGES + 1))
    )
    assert refused_password == _WRONG_PASSWORD, (
        f"the refused sixth password signed in as {refused_password!r}"
    )

    other = ctx.unique_name("sim2real-bystander-")
    other_token = _new_user(idp, user_calls, pool_id, client_id, other)
    user_calls.change_password(
        AccessToken=other_token, PreviousPassword=_password(0), ProposedPassword=_password(1)
    )
    other_in = _sign_in(user_calls, client_id, other, _password(1))
    assert other_in["AuthenticationResult"]["TokenType"] == "Bearer", (
        f"the second user's new password did not sign in: {sorted(other_in)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
