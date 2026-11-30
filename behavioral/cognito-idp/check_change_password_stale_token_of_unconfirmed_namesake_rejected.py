"""change-password-stale-token-of-unconfirmed-namesake-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-stale-token-of-unconfirmed-namesake-rejected"
GROUP = "passwords"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn) -> tuple[str, str]:
    """The ``(code, message)`` pair ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to fail but answered {answer!r}")


def _password() -> str:
    return "Pw9$" + uuid.uuid4().hex


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ChangePassword with a token minted before its user was deleted and the name signed up
    again, unconfirmed, fails with UserNotConfirmedException and leaves the password as it was;
    once the account is confirmed, its own token changes the password.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ChangePassword.html
    """
    cognito = ctx.client("cognito-idp")
    pool = cognito.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-chpw-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cognito.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    app = cognito.create_user_pool_client(
        UserPoolId=pool,
        ClientName="password-changer",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    def sign_in(name: str, password: str) -> str:
        return cognito.admin_initiate_auth(
            UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )["AuthenticationResult"]["AccessToken"]

    name = "holder-" + uuid.uuid4().hex[:8]
    original = _password()
    cognito.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
    cognito.admin_set_user_password(UserPoolId=pool, Username=name, Password=original,
                                    Permanent=True)
    old_token = sign_in(name, original)

    cognito.admin_delete_user(UserPoolId=pool, Username=name)
    current = _password()
    cognito.sign_up(ClientId=app, Username=name, Password=current)
    record = cognito.admin_get_user(UserPoolId=pool, Username=name)
    assert record["UserStatus"] == "UNCONFIRMED", (
        f"the namesake signed up as {record['UserStatus']!r}, expected UNCONFIRMED"
    )

    proposed = _password()
    refused = _error_of(lambda: cognito.change_password(
        AccessToken=old_token, PreviousPassword=current, ProposedPassword=proposed))
    assert refused == ("UserNotConfirmedException", "User is not confirmed."), (
        f"ChangePassword with the stale token answered {refused!r}"
    )

    cognito.admin_confirm_sign_up(UserPoolId=pool, Username=name)
    rejected_new = _error_of(lambda: sign_in(name, proposed))
    assert rejected_new == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the refused proposal signed in or failed differently: {rejected_new!r}"
    )

    own_token = sign_in(name, current)
    cognito.change_password(AccessToken=own_token, PreviousPassword=current,
                            ProposedPassword=proposed)
    rejected_old = _error_of(lambda: sign_in(name, current))
    assert rejected_old == ("NotAuthorizedException", "Incorrect username or password."), (
        f"the replaced password still signed in or failed differently: {rejected_old!r}"
    )
    assert sign_in(name, proposed), "the changed password returned no access token"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
