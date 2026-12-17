"""user-password-auth-refused-while-choice-password-signs-in-on-one-client."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-password-auth-refused-while-choice-password-signs-in-on-one-client"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

CHOICE_ONLY = ["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
CHOICE_AND_PASSWORD = ["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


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


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A client allowing only USER_AUTH refuses USER_PASSWORD_AUTH, yet the same password signs in
    through USER_AUTH's PASSWORD challenge there; adding the flow lets USER_PASSWORD_AUTH sign in.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-pw-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), "ResourceNotFoundException"))

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-choice-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=CHOICE_ONLY,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _undo(
            lambda p=pool, c=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
            "ResourceNotFoundException",
        )
    )

    member = ctx.unique_name("sim2real-choice-user-")
    secret = f"Pw9#{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _undo(
            lambda p=pool, u=member: idp.admin_delete_user(UserPoolId=p, Username=u),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    idp.admin_set_user_password(UserPoolId=pool, Username=member, Password=secret, Permanent=True)

    def direct():
        return idp.initiate_auth(
            ClientId=app,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": secret},
        )

    expected = ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client")
    got = _refusal(direct)
    assert got == expected, f"USER_PASSWORD_AUTH on a USER_AUTH-only client answered {got!r}, expected {expected!r}"

    choice = idp.initiate_auth(
        ClientId=app,
        AuthFlow="USER_AUTH",
        AuthParameters={"USERNAME": member, "PREFERRED_CHALLENGE": "PASSWORD", "PASSWORD": secret},
    )
    assert "ChallengeName" not in choice, (
        f"USER_AUTH with the PASSWORD challenge answered challenge {choice.get('ChallengeName')!r}"
    )
    who = idp.get_user(AccessToken=choice["AuthenticationResult"]["AccessToken"])["Username"]
    assert who == member, f"the USER_AUTH token resolved to {who!r}, expected the user who signed in"

    idp.update_user_pool_client(UserPoolId=pool, ClientId=app, ExplicitAuthFlows=CHOICE_AND_PASSWORD)
    stored = idp.describe_user_pool_client(UserPoolId=pool, ClientId=app)["UserPoolClient"]
    assert sorted(stored["ExplicitAuthFlows"]) == sorted(CHOICE_AND_PASSWORD), (
        f"the client reads back flows {sorted(stored['ExplicitAuthFlows'])!r}"
    )

    # the client update reaches the sign-in path eventually; poll until the flow is honoured
    granted = None
    for attempt in range(10):
        try:
            granted = direct()
            break
        except ClientError as err:
            if (err.response["Error"]["Code"], err.response["Error"].get("Message")) != expected:
                raise
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
    assert granted is not None, "USER_PASSWORD_AUTH stayed refused after the client allowed it"
    assert "ChallengeName" not in granted, f"the allowed flow answered challenge {granted.get('ChallengeName')!r}"
    again = idp.get_user(AccessToken=granted["AuthenticationResult"]["AccessToken"])["Username"]
    assert again == member, f"the USER_PASSWORD_AUTH token resolved to {again!r}, expected the signed-in user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
