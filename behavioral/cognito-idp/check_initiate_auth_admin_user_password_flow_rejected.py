"""initiate-auth-admin-user-password-flow-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-admin-user-password-flow-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

POOL_ID_SHAPE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[A-Za-z0-9]+$")
CLIENT_ID_SHAPE = re.compile(r"^[a-z0-9]{20,}$")

CLIENT_FLOWS = [
    "ALLOW_ADMIN_USER_PASSWORD_AUTH",
    "ALLOW_USER_PASSWORD_AUTH",
    "ALLOW_REFRESH_TOKEN_AUTH",
]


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


def _signed_in_as(idp, auth: dict, label: str) -> str:
    """The Username GetUser reports for the access token in ``auth``."""
    result = auth.get("AuthenticationResult")
    assert result and result.get("AccessToken") and result.get("IdToken"), (
        f"{label}: expected access and ID tokens, got {sorted(auth)!r}"
    )
    return idp.get_user(AccessToken=result["AccessToken"])["Username"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth refuses ADMIN_USER_PASSWORD_AUTH whether or not the client allows it, while the
    same credentials sign in through AdminInitiateAuth and USER_PASSWORD_AUTH; once the client drops
    the admin flow, AdminInitiateAuth refuses it as not enabled for the client.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_InitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-adminflow-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert POOL_ID_SHAPE.match(pool_id), f"CreateUserPool returned a pool id of unexpected shape {pool_id!r}"

    client_name = ctx.unique_name("sim2real-adminflow-app-")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=client_name,
        ExplicitAuthFlows=CLIENT_FLOWS,
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_SHAPE.match(client_id), (
        f"CreateUserPoolClient returned a client id of unexpected shape {client_id!r}"
    )

    username = ctx.unique_name("sim2real-adminflow-user-")
    password = f"Pw{secrets.token_hex(8)}!Zz9"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)
    credentials = {"USERNAME": username, "PASSWORD": password}

    admin = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=credentials,
    )
    who = _signed_in_as(idp, admin, "AdminInitiateAuth ADMIN_USER_PASSWORD_AUTH")
    assert who == username, f"AdminInitiateAuth signed in a different user: {who!r}"

    def client_side_admin_flow() -> tuple[str, str]:
        return _refusal(lambda: idp.initiate_auth(
            ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=credentials,
        ))

    got = client_side_admin_flow()
    assert got == ("InvalidParameterException", "Initiate Auth method not supported."), (
        f"InitiateAuth with the admin-only flow answered {got!r}"
    )

    client_side = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH", AuthParameters=credentials,
    )
    who = _signed_in_as(idp, client_side, "InitiateAuth USER_PASSWORD_AUTH")
    assert who == username, f"InitiateAuth USER_PASSWORD_AUTH signed in a different user: {who!r}"

    status = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "CONFIRMED", f"the refused flow left the user in status {status!r}"

    narrowed = [flow for flow in CLIENT_FLOWS if flow != "ALLOW_ADMIN_USER_PASSWORD_AUTH"]
    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=client_name, ExplicitAuthFlows=narrowed,
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == sorted(narrowed), f"after the update the client reports auth flows {sorted(flows)!r}"

    admin_after = _refusal(lambda: idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH", AuthParameters=credentials,
    ))
    assert admin_after == ("InvalidParameterException", "Auth flow not enabled for this client"), (
        f"AdminInitiateAuth after the client dropped the admin flow answered {admin_after!r}"
    )
    got = client_side_admin_flow()
    assert got == ("InvalidParameterException", "Initiate Auth method not supported."), (
        f"InitiateAuth with the admin-only flow, after the client dropped it, answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
