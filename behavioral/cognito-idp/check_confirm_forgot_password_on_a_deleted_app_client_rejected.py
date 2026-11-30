"""confirm-forgot-password-on-a-deleted-app-client-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "confirm-forgot-password-on-a-deleted-app-client-rejected"
GROUP = "password-recovery"
SERVICES = ["cognito-idp"]

_OLD_PASSWORD = "Kp4$juniper-Wharf"
_NEW_PASSWORD = "Zm6%meadow-Copper"
_USER = "recovering-user"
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


def _new_client(ctx, idp, pool_id: str, name: str) -> str:
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=name,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda c=client_id: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
            "ResourceNotFoundException",
        )
    )
    return client_id


def _sign_in(idp, pool_id: str, client_id: str, password: str):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _USER, "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ConfirmForgotPassword naming an app client deleted from the pool is refused with
    ResourceNotFoundException and the password is unchanged; a live client gets past that check.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cfpclient-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    live_client = _new_client(ctx, idp, pool_id, "recovery-live")
    doomed_client = _new_client(ctx, idp, pool_id, "recovery-retired")

    idp.admin_create_user(UserPoolId=pool_id, Username=_USER, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
        )
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=_USER, Password=_OLD_PASSWORD, Permanent=True
    )
    before = _sign_in(idp, pool_id, doomed_client, _OLD_PASSWORD)
    assert "AuthenticationResult" in before, (
        f"sign-in through the client before its deletion returned {sorted(before)!r}"
    )

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed_client)

    def confirm(client_id: str):
        return idp.confirm_forgot_password(
            ClientId=client_id,
            Username=_USER,
            ConfirmationCode="482913",
            Password=_NEW_PASSWORD,
        )

    got = _refusal(lambda: confirm(doomed_client))
    assert got == ("ResourceNotFoundException", "Username/client id combination not found."), (
        f"ConfirmForgotPassword through the deleted client answered {got!r}"
    )

    neighbour = _refusal(lambda: confirm(live_client))
    assert neighbour == _NO_CODE, (
        f"the same request through the live client answered {neighbour!r}"
    )

    old = _sign_in(idp, pool_id, live_client, _OLD_PASSWORD)
    assert "AuthenticationResult" in old, (
        f"the original password no longer signs in after the refusal: {sorted(old)!r}"
    )
    new = _refusal(lambda: _sign_in(idp, pool_id, live_client, _NEW_PASSWORD))
    assert new == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the refused new password answered {new!r}"
    )
    stale = _refusal(lambda: _sign_in(idp, pool_id, doomed_client, _OLD_PASSWORD))
    assert stale == ("ResourceNotFoundException", f"User pool client {doomed_client} does not exist."), (
        f"signing in through the deleted client answered {stale!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
