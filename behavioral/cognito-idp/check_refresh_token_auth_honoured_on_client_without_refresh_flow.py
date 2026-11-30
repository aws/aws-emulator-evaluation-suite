"""refresh-token-auth-honoured-on-client-without-refresh-flow."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-auth-honoured-on-client-without-refresh-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Lamp-Quartz-81!river"
PASSWORD_ONLY = ["ALLOW_USER_PASSWORD_AUTH"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """REFRESH_TOKEN_AUTH renews tokens on a client whose ExplicitAuthFlows omit
    ALLOW_REFRESH_TOKEN_AUTH, while a password flow the client does not list is refused.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rta-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rta-app-"),
        ExplicitAuthFlows=PASSWORD_ONLY,
    )["UserPoolClient"]["ClientId"]
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    flows = sorted(stored["UserPoolClient"]["ExplicitAuthFlows"])
    assert flows == PASSWORD_ONLY, f"the client stores flows {flows!r}, expected {PASSWORD_ONLY!r}"

    user = ctx.unique_name("rta-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=SECRET, Permanent=True)

    first = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": SECRET},
    )["AuthenticationResult"]
    assert first.get("RefreshToken"), f"password sign-in returned only {sorted(first)!r}"

    # A flow the client does not list is refused on this same client.
    got = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_SRP_AUTH",
        AuthParameters={"USERNAME": user, "SRP_A": "1f"},
    ))
    assert got == ("InvalidParameterException", "USER_SRP_AUTH is not enabled for the client."), (
        f"USER_SRP_AUTH on a password-only client answered {got!r}"
    )

    renewed = idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]
    assert "RefreshToken" not in renewed, "REFRESH_TOKEN_AUTH re-issued a refresh token"
    assert renewed["AccessToken"] != first["AccessToken"], "the refresh returned the same access token"
    me = idp.get_user(AccessToken=renewed["AccessToken"])
    assert me["Username"] == user, "the refreshed access token resolves to a different user"

    idp.revoke_token(Token=first["RefreshToken"], ClientId=client_id)
    revoked = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    ))
    assert revoked == ("NotAuthorizedException", "Refresh Token has been revoked"), (
        f"refreshing with a revoked token answered {revoked!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
