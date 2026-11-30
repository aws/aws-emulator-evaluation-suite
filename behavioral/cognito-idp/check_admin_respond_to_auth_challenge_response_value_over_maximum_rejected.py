"""admin-respond-to-auth-challenge-response-value-over-maximum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-response-value-over-maximum-rejected"
GROUP = "challenge-validation"
SERVICES = ["cognito-idp"]

_MAX = 131072
_TEMPORARY = "Saffron-Kettle-58"
_CHOSEN = "Willow-Beacon-63"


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


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD challenge response over 131072 characters is refused as malformed and leaves the
    user in FORCE_CHANGE_PASSWORD; a valid response then completes the challenge and signs in.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-chalresp-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-chalresp-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _guarded(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    username = ctx.unique_name("member-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS", TemporaryPassword=_TEMPORARY
    )
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )

    started = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _TEMPORARY},
    )
    assert started.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"temporary-password sign-in answered challenge {started.get('ChallengeName')!r}"
    )
    session = started["Session"]

    def respond(new_password: str) -> dict:
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=client_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": new_password},
        )

    got = _refusal(lambda: respond("Q" * (_MAX + 1)))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'challengeResponses' failed to satisfy constraint: "
        f"Map value must satisfy constraint: [Member must have length less than or equal to {_MAX}, "
        "Member must have length greater than or equal to 0]",
    )
    assert got == want, f"{_MAX + 1}-character NEW_PASSWORD: expected {want!r}, got {got!r}"
    status = _status(idp, pool_id, username)
    assert status == "FORCE_CHANGE_PASSWORD", f"user status after the refused response: {status!r}"

    done = respond(_CHOSEN)
    assert "AccessToken" in done.get("AuthenticationResult", {}), (
        f"valid NEW_PASSWORD response on the same session issued no tokens: {sorted(done)!r}"
    )
    status = _status(idp, pool_id, username)
    assert status == "CONFIRMED", f"user status after completing the challenge: {status!r}"
    again = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": _CHOSEN},
    )
    assert "AccessToken" in again.get("AuthenticationResult", {}), (
        f"the chosen password does not sign in: {sorted(again)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
