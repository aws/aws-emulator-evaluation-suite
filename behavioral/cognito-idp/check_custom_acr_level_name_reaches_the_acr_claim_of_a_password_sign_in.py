"""custom-acr-level-name-reaches-the-acr-claim-of-a-password-sign-in."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-acr-level-name-reaches-the-acr-claim-of-a-password-sign-in"
GROUP = "acr-levels"
SERVICES = ["cognito-idp"]

_LEVEL_ONE_NAME = "urn:example:assurance:password-only"
_SECRET = "Acr-Level1-Pw-7731!"
_POOL_GONE = "ResourceNotFoundException"


def _undo(call, *gone: str):
    """Cleanup that runs ``call`` and raises unless the error says the resource is already gone."""

    def run_it() -> None:
        try:
            call()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone:
                raise

    return run_it


def _payload(jwt: str) -> dict:
    """Claims of a compact JWT, decoded without verifying its signature."""
    segments = jwt.split(".")
    assert len(segments) == 3, f"token has {len(segments)} dot-separated segments, expected 3"
    body = segments[1] + "=" * (-len(segments[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(body))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A pool that renames ACR Level1 reports that name as the acr claim of the ID and access
    tokens a password-only sign-in returns, and DescribeUserPool keeps the other levels' defaults.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_CreateUserPool.html
    """
    idp = ctx.client("cognito-idp")
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-acrname-"),
        UserPoolTier="ESSENTIALS",
        AcrConfiguration={"Level1": {"AcrValue": _LEVEL_ONE_NAME}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool = created["Id"]
    ctx.on_cleanup(_undo(lambda p=pool: idp.delete_user_pool(UserPoolId=p), _POOL_GONE))

    app = idp.create_user_pool_client(
        UserPoolId=pool, ClientName=ctx.unique_name("sim2real-behav-acrapp-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_undo(
        lambda p=pool, a=app: idp.delete_user_pool_client(UserPoolId=p, ClientId=a), _POOL_GONE))

    person = ctx.unique_name("sim2real-behav-acruser-")
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(
        lambda p=pool, u=person: idp.admin_delete_user(UserPoolId=p, Username=u),
        _POOL_GONE, "UserNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=_SECRET, Permanent=True)

    levels = idp.describe_user_pool(UserPoolId=pool)["UserPool"].get("AcrConfiguration")
    assert levels == {
        "Level1": {"AcrValue": _LEVEL_ONE_NAME},
        "Level2": {"AcrValue": "urn:cognito:loa:2"},
        "Level3": {"AcrValue": "urn:cognito:loa:3"},
        "Level4": {"AcrValue": "urn:cognito:loa:4"},
    }, f"DescribeUserPool AcrConfiguration was {levels!r}"

    result = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": person, "PASSWORD": _SECRET},
    )
    assert "ChallengeName" not in result, (
        f"password sign-in returned challenge {result.get('ChallengeName')!r} instead of tokens"
    )
    issued = result["AuthenticationResult"]
    id_acr = _payload(issued["IdToken"]).get("acr")
    access_acr = _payload(issued["AccessToken"]).get("acr")
    assert id_acr == _LEVEL_ONE_NAME, f"ID token acr was {id_acr!r}, expected {_LEVEL_ONE_NAME!r}"
    assert access_acr == _LEVEL_ONE_NAME, (
        f"access token acr was {access_acr!r}, expected {_LEVEL_ONE_NAME!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
