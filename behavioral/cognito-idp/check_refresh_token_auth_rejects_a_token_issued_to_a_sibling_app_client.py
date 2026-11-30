"""refresh-token-auth-rejects-a-token-issued-to-a-sibling-app-client."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-auth-rejects-a-token-issued-to-a-sibling-app-client"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_SECRET = "Renewal-Token-Use7!"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _client_claim(jwt: str) -> str:
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["client_id"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """REFRESH_TOKEN_AUTH refuses a refresh token presented to an app client other than the one it
    was issued to, issues nothing, and the same token still renews tokens on its own client.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-refresh-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    owner = idp.create_user_pool_client(UserPoolId=pool_id, ClientName="issuing-app",
                                        ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    other = idp.create_user_pool_client(UserPoolId=pool_id, ClientName="sibling-app",
                                        ExplicitAuthFlows=flows)["UserPoolClient"]["ClientId"]
    user = "renewer"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)

    signed_in = idp.initiate_auth(ClientId=owner, AuthFlow="USER_PASSWORD_AUTH",
                                  AuthParameters={"USERNAME": user, "PASSWORD": _SECRET})
    refresh = signed_in["AuthenticationResult"]["RefreshToken"]

    got = _refusal(lambda: idp.initiate_auth(ClientId=other, AuthFlow="REFRESH_TOKEN_AUTH",
                                             AuthParameters={"REFRESH_TOKEN": refresh}))
    expected = ("NotAuthorizedException", "Refresh Token has different Client")
    assert got == expected, f"the sibling client answered {got!r}, expected {expected!r}"

    renewed = idp.initiate_auth(ClientId=owner, AuthFlow="REFRESH_TOKEN_AUTH",
                                AuthParameters={"REFRESH_TOKEN": refresh})
    result = renewed["AuthenticationResult"]
    assert "RefreshToken" not in result, "a refresh without rotation returned a new refresh token"
    assert _client_claim(result["AccessToken"]) == owner, (
        "the renewed access token names a client other than the issuing one"
    )
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == user, f"the renewed token belongs to {me['Username']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
