"""admin-user-auth-without-preferred-challenge-lists-each-users-factors."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'admin-user-auth-without-preferred-challenge-lists-each-users-factors'
GROUP = 'choice-based-sign-in'
SERVICES = ['cognito-idp']

_INBOX = "success@simulator.amazonses.com"


def _pool_teardown(idp, pool_id: str):
    def _undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _undo


def _member(idp, pool_id: str, attrs: list) -> tuple:
    """A confirmed user holding a permanent password plus ``attrs``; (username, password)."""
    name = f"u-{uuid.uuid4().hex[:12]}"
    secret = f"Wk5^{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=name, MessageAction="SUPPRESS",
                          TemporaryPassword=f"Rn2*{uuid.uuid4().hex}", UserAttributes=attrs)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=name, Password=secret, Permanent=True)
    return name, secret


def _select(idp, pool_id: str, client_id: str, username: str) -> dict:
    resp = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": username},
    )
    assert resp.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"AdminInitiateAuth USER_AUTH without PREFERRED_CHALLENGE answered "
        f"{resp.get('ChallengeName')!r}"
    )
    assert resp.get("Session"), "SELECT_CHALLENGE came back without a Session"
    return resp


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth USER_AUTH without PREFERRED_CHALLENGE answers SELECT_CHALLENGE listing the
    factors each user is eligible for (EMAIL_OTP only with a verified email); PASSWORD then signs in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-adminselect-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD", "EMAIL_OTP"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_pool_teardown(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an Id not of the form {ctx.region}_<alphanumeric>, {len(pool_id)} chars"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="admin-choice",
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId outside [\\w+]{{1,128}}, {len(client_id)} chars"
    )

    mailed, mailed_pw = _member(idp, pool_id, [{"Name": "email", "Value": _INBOX},
                                               {"Name": "email_verified", "Value": "true"}])
    plain, _ = _member(idp, pool_id, [])

    with_email = _select(idp, pool_id, client_id, mailed)["AvailableChallenges"]
    without_email = _select(idp, pool_id, client_id, plain)["AvailableChallenges"]
    assert {"PASSWORD", "EMAIL_OTP"} <= set(with_email), (
        f"a user with a verified email should be offered PASSWORD and EMAIL_OTP: {with_email!r}"
    )
    assert "PASSWORD" in without_email and "EMAIL_OTP" not in without_email, (
        f"a user with no email should be offered PASSWORD without EMAIL_OTP: {without_email!r}"
    )
    assert set(with_email) - set(without_email) == {"EMAIL_OTP"}, (
        f"the two offers should differ by EMAIL_OTP alone: {with_email!r} vs {without_email!r}"
    )

    session = _select(idp, pool_id, client_id, mailed)["Session"]
    answer = idp.admin_respond_to_auth_challenge(
        UserPoolId=pool_id, ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=session,
        ChallengeResponses={"USERNAME": mailed, "ANSWER": "PASSWORD", "PASSWORD": mailed_pw},
    )
    result = answer.get("AuthenticationResult") or {}
    assert result.get("AccessToken"), (
        f"answering SELECT_CHALLENGE with PASSWORD should issue tokens, got "
        f"{answer.get('ChallengeName')!r} and keys {sorted(result)!r}"
    )
    owner = idp.get_user(AccessToken=result["AccessToken"])["Username"]
    assert owner == mailed, f"the issued access token belongs to {owner!r}, not {mailed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
