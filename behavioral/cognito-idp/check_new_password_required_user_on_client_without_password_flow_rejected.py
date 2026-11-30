"""new-password-required-user-on-client-without-password-flow-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-password-required-user-on-client-without-password-flow-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SRP_FLOWS = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
PASSWORD_FLOWS = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; a success raises, quoting what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A user holding a temporary password gets no NEW_PASSWORD_REQUIRED challenge from a client
    without ALLOW_USER_PASSWORD_AUTH and stays FORCE_CHANGE_PASSWORD; a client allowing it completes it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-temp-pw-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException")
    )

    clients = {}
    for label, flows in (("srp", SRP_FLOWS), ("password", PASSWORD_FLOWS)):
        cid = idp.create_user_pool_client(
            UserPoolId=pool_id,
            ClientName=ctx.unique_name(f"sim2real-{label}-app-"),
            GenerateSecret=False,
            ExplicitAuthFlows=flows,
        )["UserPoolClient"]["ClientId"]
        ctx.on_cleanup(
            _teardown(
                lambda c=cid: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=c),
                "ResourceNotFoundException",
            )
        )
        clients[label] = cid

    username = ctx.unique_name("sim2real-temp-user-")
    temporary = "Tt7!" + secrets.token_urlsafe(16)
    chosen = "Cc3$" + secrets.token_urlsafe(16)
    idp.admin_create_user(
        UserPoolId=pool_id, Username=username, TemporaryPassword=temporary, MessageAction="SUPPRESS"
    )
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )

    def _status() -> str:
        return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]

    assert _status() == "FORCE_CHANGE_PASSWORD", f"a new user with a temporary password: {_status()!r}"

    def _sign_in(client_id: str, pw: str) -> dict:
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": pw},
        )

    code, message = _refusal(lambda: _sign_in(clients["srp"], temporary))
    assert (code, message) == ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client"), (
        f"USER_PASSWORD_AUTH on a client without the flow: got {code!r} {message!r}"
    )
    assert _status() == "FORCE_CHANGE_PASSWORD", (
        f"the refused sign-in must leave the user FORCE_CHANGE_PASSWORD, got {_status()!r}"
    )

    challenge = _sign_in(clients["password"], temporary)
    assert challenge.get("ChallengeName") == "NEW_PASSWORD_REQUIRED", (
        f"a client allowing the flow should issue NEW_PASSWORD_REQUIRED, got {challenge.get('ChallengeName')!r}"
    )
    assert "AuthenticationResult" not in challenge, "a challenge answer must not carry tokens yet"
    done = idp.respond_to_auth_challenge(
        ClientId=clients["password"],
        ChallengeName="NEW_PASSWORD_REQUIRED",
        Session=challenge["Session"],
        ChallengeResponses={"USERNAME": username, "NEW_PASSWORD": chosen},
    )
    token = (done.get("AuthenticationResult") or {}).get("AccessToken")
    assert token, f"answering NEW_PASSWORD_REQUIRED should issue tokens, got keys {sorted(done)!r}"
    assert idp.get_user(AccessToken=token)["Username"] == username, "the token names another user"
    assert _status() == "CONFIRMED", f"after the new password the user should be CONFIRMED, got {_status()!r}"

    again = _sign_in(clients["password"], chosen)
    assert "AccessToken" in (again.get("AuthenticationResult") or {}), (
        f"the chosen password should sign in without a challenge, got {again.get('ChallengeName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
