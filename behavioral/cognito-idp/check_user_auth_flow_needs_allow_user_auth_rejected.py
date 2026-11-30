"""user-auth-flow-needs-allow-user-auth-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-flow-needs-allow-user-auth-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

POOL_ID_SHAPE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[A-Za-z0-9]+$")
CLIENT_ID_SHAPE = re.compile(r"^[a-z0-9]{20,}$")

WITHOUT_CHOICE = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
WITH_CHOICE = ["ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop(fn, *gone_codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return undo


def _tokens_user(idp, auth: dict, label: str) -> str:
    result = auth.get("AuthenticationResult")
    assert result and result.get("AccessToken") and result.get("RefreshToken"), (
        f"{label}: expected tokens, got {sorted(auth)!r}"
    )
    return idp.get_user(AccessToken=result["AccessToken"])["Username"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """USER_AUTH on an app client without ALLOW_USER_AUTH is refused; once the client allows it,
    the same request gets a SELECT_CHALLENGE whose PASSWORD answer issues the user's tokens.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-choice-pool-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert POOL_ID_SHAPE.match(pool_id), f"CreateUserPool returned a pool id of unexpected shape {pool_id!r}"

    client_name = ctx.unique_name("sim2real-choice-app-")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=client_name,
        ExplicitAuthFlows=WITHOUT_CHOICE, GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_SHAPE.match(client_id), (
        f"CreateUserPoolClient returned a client id of unexpected shape {client_id!r}"
    )

    username = ctx.unique_name("sim2real-choice-user-")
    password = f"Pw{secrets.token_hex(8)}!Zz9"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    control = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    assert _tokens_user(idp, control, "USER_PASSWORD_AUTH control") == username

    got = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": username},
    ))
    assert got == ("InvalidParameterException", "USER_AUTH flow not enabled for this client"), (
        f"USER_AUTH on a client without ALLOW_USER_AUTH answered {got!r}"
    )

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=client_name, ExplicitAuthFlows=WITH_CHOICE,
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)[
        "UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == sorted(WITH_CHOICE), f"client flows after the update: {flows!r}"

    offer = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_AUTH", AuthParameters={"USERNAME": username},
    )
    assert offer.get("ChallengeName") == "SELECT_CHALLENGE", (
        f"USER_AUTH with only a USERNAME answered challenge {offer.get('ChallengeName')!r}"
    )
    offered = offer.get("AvailableChallenges", [])
    assert "PASSWORD" in offered, f"a password-only pool offered {offered!r}"

    chosen = idp.respond_to_auth_challenge(
        ClientId=client_id, ChallengeName="SELECT_CHALLENGE", Session=offer["Session"],
        ChallengeResponses={"USERNAME": username, "ANSWER": "PASSWORD", "PASSWORD": password},
    )
    assert _tokens_user(idp, chosen, "SELECT_CHALLENGE answered with PASSWORD") == username


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
