"""initiate-auth-admin-user-password-auth-flow-rejected-on-the-public-operation."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-admin-user-password-auth-flow-rejected-on-the-public-operation"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

KEYPHRASE = "Jp6&eWc1-Su5mDx%"
BOTH_SIDES = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _refused(fn):
    """(code, message, response) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _drop(undo):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return call


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ADMIN_USER_PASSWORD_AUTH is a server-side flow: the public InitiateAuth refuses it even on a
    client that allows it, while AdminInitiateAuth with that flow and InitiateAuth with
    USER_PASSWORD_AUTH both sign the same user in on that client.
    """
    idp = ctx.client("cognito-idp")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-adm-flow-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": "admin-flow-public-op"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool)))

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-adm-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=list(BOTH_SIDES),
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool_client(UserPoolId=pool, ClientId=app)))

    login = ctx.unique_name("sim2real-adm-user-")
    idp.admin_create_user(UserPoolId=pool, Username=login, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda: idp.admin_delete_user(UserPoolId=pool, Username=login)))
    idp.admin_set_user_password(UserPoolId=pool, Username=login, Password=KEYPHRASE, Permanent=True)
    creds = {"USERNAME": login, "PASSWORD": KEYPHRASE}

    server_side = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=creds
    )
    admin_token = server_side.get("AuthenticationResult", {}).get("AccessToken")
    assert admin_token, f"AdminInitiateAuth issued no access token: {sorted(server_side)!r}"
    assert idp.get_user(AccessToken=admin_token)["Username"] == login, "admin token names another user"

    code, message, response = _refused(
        lambda: idp.initiate_auth(ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=creds)
    )
    assert (code, message) == ("InvalidParameterException", "Initiate Auth method not supported."), (
        f"InitiateAuth with ADMIN_USER_PASSWORD_AUTH answered {code!r}: {message!r}"
    )
    assert "AuthenticationResult" not in response, (
        f"the refused public call carried tokens: {sorted(response)!r}"
    )

    # The legal neighbour on the public operation: the client-side password flow.
    client_side = idp.initiate_auth(ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters=creds)
    public_token = client_side.get("AuthenticationResult", {}).get("AccessToken")
    assert public_token, f"USER_PASSWORD_AUTH issued no access token: {sorted(client_side)!r}"
    assert idp.get_user(AccessToken=public_token)["Username"] == login, "public token names another user"

    after = idp.admin_get_user(UserPoolId=pool, Username=login)
    assert (after["UserStatus"], after["Enabled"]) == ("CONFIRMED", True), (
        f"the user is now {after['UserStatus']!r}, enabled {after['Enabled']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
