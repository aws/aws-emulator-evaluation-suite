"""select-challenge-session-answered-through-client-without-user-auth-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "select-challenge-session-answered-through-client-without-user-auth-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _undo(action, *gone: str):
    """Cleanup that runs ``action`` and raises unless the error says the resource is already gone."""

    def _run() -> None:
        try:
            action()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return _run


def _refusal(call) -> tuple:
    """``(code, message)`` of a refused call; an accepted call fails the check with its answer."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _client(ctx, idp, pool: str, label: str, flows: list) -> str:
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name(f"sim2real-{label}-"),
        GenerateSecret=False,
        ExplicitAuthFlows=flows,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _undo(
            lambda p=pool, c=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
            "ResourceNotFoundException",
        )
    )
    return app


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A SELECT_CHALLENGE session answered through a client that lacks ALLOW_USER_AUTH is refused,
    while the client that issued the challenge completes a fresh one with tokens.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-select-xc-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))

    chooser = _client(ctx, idp, pool, "chooser", ["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"])
    plain = _client(ctx, idp, pool, "plain", ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"])

    person = ctx.unique_name("sim2real-select-user-")
    secret = f"Pw4%{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _undo(
            lambda p=pool, u=person: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=secret, Permanent=True)

    def offer() -> dict:
        resp = idp.initiate_auth(ClientId=chooser, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": person})
        assert resp.get("ChallengeName") == "SELECT_CHALLENGE", (
            f"USER_AUTH with only USERNAME answered {resp.get('ChallengeName')!r}"
        )
        assert "PASSWORD" in resp.get("AvailableChallenges", []), (
            f"the offer lists {resp.get('AvailableChallenges')!r}, without PASSWORD"
        )
        return resp

    def answer(client_id: str, session: str) -> dict:
        return idp.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="SELECT_CHALLENGE",
            Session=session,
            ChallengeResponses={"USERNAME": person, "ANSWER": "PASSWORD", "PASSWORD": secret},
        )

    stolen = offer()
    got = _refusal(lambda: answer(plain, stolen["Session"]))
    expected = (
        "InvalidParameterException",
        "The SELECT_CHALLENGE challenge can only be used with the USER_AUTH AuthFlow.",
    )
    assert got == expected, f"the session answered through the other client gave {got!r}, expected {expected!r}"

    # the other client is itself working: its own password flow signs the same user in
    direct = idp.initiate_auth(
        ClientId=plain,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": person, "PASSWORD": secret},
    )
    assert "ChallengeName" not in direct, f"USER_PASSWORD_AUTH answered challenge {direct.get('ChallengeName')!r}"

    done = answer(chooser, offer()["Session"])
    assert "ChallengeName" not in done, f"the issuing client's answer gave challenge {done.get('ChallengeName')!r}"
    who = idp.get_user(AccessToken=done["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == person, f"the SELECT_CHALLENGE token resolved to {who!r}, expected the signed-in user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
