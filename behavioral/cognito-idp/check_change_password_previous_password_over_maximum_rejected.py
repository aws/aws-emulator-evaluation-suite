"""change-password-previous-password-over-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-previous-password-over-maximum-rejected"
GROUP = "password-validation"
SERVICES = ["cognito-idp"]

_MAX = 256
_CURRENT = "Orchid-Lantern-42"
_PROPOSED = "Granite-Harbor-97"


def _guarded(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted but should have been refused: {out!r}")


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> dict:
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ChangePassword refuses a previous password over 256 characters as malformed, while one of
    exactly 256 reaches the credential check; neither changes which password signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chgpw-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-chgpw-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    username = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_CURRENT, Permanent=True)
    token = _sign_in(idp, pool_id, client_id, username, _CURRENT)["AuthenticationResult"]["AccessToken"]

    over = "P" * (_MAX + 1)
    got = _refusal(
        lambda: idp.change_password(PreviousPassword=over, ProposedPassword=_PROPOSED, AccessToken=token)
    )
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'previousPassword' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX}",
    )
    assert got == want, f"{_MAX + 1}-character previous password: expected {want!r}, got {got!r}"

    at_max = "P" * _MAX
    got = _refusal(
        lambda: idp.change_password(PreviousPassword=at_max, ProposedPassword=_PROPOSED, AccessToken=token)
    )
    want = ("NotAuthorizedException", "Incorrect username or password.")
    assert got == want, f"{_MAX}-character wrong previous password: expected {want!r}, got {got!r}"

    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, _PROPOSED))
    assert got == want, f"proposed password signed in after two refused changes: {got!r}"
    still = _sign_in(idp, pool_id, client_id, username, _CURRENT)
    assert "AccessToken" in still.get("AuthenticationResult", {}), (
        f"current password no longer signs in after refused changes: {sorted(still)!r}"
    )

    idp.change_password(PreviousPassword=_CURRENT, ProposedPassword=_PROPOSED, AccessToken=token)
    moved = _sign_in(idp, pool_id, client_id, username, _PROPOSED)
    assert "AccessToken" in moved.get("AuthenticationResult", {}), (
        f"proposed password does not sign in after a valid change: {sorted(moved)!r}"
    )
    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, _CURRENT))
    assert got == want, f"replaced password still answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
