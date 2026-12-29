"""admin-password-challenge-name-on-a-select-challenge-session-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-password-challenge-name-on-a-select-challenge-session-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_KEEP = {"sim2real": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``call()`` raises; an acceptance fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SELECT_CHALLENGE session offering PASSWORD refuses an AdminRespondToAuthChallenge named
    PASSWORD, even with the right password, with InvalidParameterException; the same credentials
    sent as SELECT_CHALLENGE with ANSWER PASSWORD issue tokens for that user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminRespondToAuthChallenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pwchoice-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags=_KEEP,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned pool id {pool_id!r}"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="password-choice-app",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[0-9a-z]{1,128}", client_id), (
        f"CreateUserPoolClient returned client id {client_id!r}"
    )

    signer, secret = "jane.doe", "Rotor-Plain7!q"
    idp.admin_create_user(UserPoolId=pool_id, Username=signer, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=signer, Password=secret,
                                Permanent=True)

    def open_choice() -> str:
        opened = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": signer},
        )
        assert opened.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with only a username opened {opened.get('ChallengeName')!r}"
        )
        assert "AuthenticationResult" not in opened, "tokens were issued before any credential"
        offered = opened.get("AvailableChallenges", [])
        assert "PASSWORD" in offered, f"SELECT_CHALLENGE offered {offered!r}, without PASSWORD"
        session = opened.get("Session")
        assert isinstance(session, str) and 20 <= len(session) <= 4096, (
            f"SELECT_CHALLENGE carried a Session of {len(session or '')} characters"
        )
        return session

    named_password = _refusal(lambda: idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="PASSWORD", Session=open_choice(),
        ChallengeResponses={"USERNAME": signer, "PASSWORD": secret},
    ))
    assert named_password == ("InvalidParameterException", "Challenge type not supported."), (
        f"a PASSWORD-named answer to SELECT_CHALLENGE answered {named_password!r}"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username=signer)["UserStatus"]
    assert status == "CONFIRMED", f"after the refused answer the user is {status!r}"

    done = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SELECT_CHALLENGE",
        Session=open_choice(),
        ChallengeResponses={"USERNAME": signer, "ANSWER": "PASSWORD", "PASSWORD": secret},
    )
    assert "ChallengeName" not in done, (
        f"the SELECT_CHALLENGE answer led to a further challenge {done.get('ChallengeName')!r}"
    )
    result = done.get("AuthenticationResult") or {}
    assert result.get("AccessToken") and result.get("RefreshToken"), (
        f"the SELECT_CHALLENGE answer returned authentication keys {sorted(result)!r}"
    )
    who = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert who == signer, f"the issued access token resolves to {who!r}, not {signer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
