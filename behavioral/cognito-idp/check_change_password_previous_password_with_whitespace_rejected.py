"""change-password-previous-password-with-whitespace-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-previous-password-with-whitespace-rejected"
GROUP = "validation"
SERVICES = ["cognito-idp"]

_CURRENT = "Tq4#wLm8Zr2!"
_PROPOSED = "Hv7$kNp3Xc9!"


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused but it succeeded")


def _sign_in(idp, pool_id: str, client_id: str, user: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangePassword refuses a previous password that differs from the real one only by a space as
    incorrect, leaving the password unchanged; the real previous password then rotates it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chpw-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="password-rotation",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    user = "martha.rivera"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_CURRENT, Permanent=True)
    access_token = _sign_in(idp, pool_id, client_id, user, _CURRENT)["AccessToken"]

    spaced = _CURRENT[:6] + " " + _CURRENT[6:]
    code, message = _refusal(
        lambda: idp.change_password(
            PreviousPassword=spaced, ProposedPassword=_PROPOSED, AccessToken=access_token
        )
    )
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a previous password with a space gave {(code, message)!r}"
    )

    code, message = _refusal(lambda: _sign_in(idp, pool_id, client_id, user, _PROPOSED))
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the proposed password after the refusal gave {(code, message)!r}"
    )
    still = _sign_in(idp, pool_id, client_id, user, _CURRENT)
    assert still.get("AccessToken"), "the unchanged password no longer signs in after the refusal"

    idp.change_password(PreviousPassword=_CURRENT, ProposedPassword=_PROPOSED, AccessToken=access_token)
    rotated = _sign_in(idp, pool_id, client_id, user, _PROPOSED)
    assert rotated.get("AccessToken"), "the rotated password does not sign in"
    code, message = _refusal(lambda: _sign_in(idp, pool_id, client_id, user, _CURRENT))
    assert (code, message) == ("NotAuthorizedException", "Incorrect username or password."), (
        f"signing in with the replaced password gave {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
