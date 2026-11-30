"""custom-auth-without-define-auth-challenge-trigger-rejected."""
from __future__ import annotations

import re
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-auth-without-define-auth-challenge-trigger-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

POOL_ID_SHAPE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d_[A-Za-z0-9]+$")
CLIENT_ID_SHAPE = re.compile(r"^[a-z0-9]{20,}$")
PASSWORD_ONLY = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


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
    """CUSTOM_AUTH is refused as not enabled while the app client lacks ALLOW_CUSTOM_AUTH; once an
    update adds that flow, the refusal becomes the pool's missing define-auth-challenge trigger, the
    pool still reports no such trigger, and USER_PASSWORD_AUTH on the same client signs in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-lambda-challenge.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-custom-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    assert POOL_ID_SHAPE.match(pool_id), f"CreateUserPool returned a pool id of unexpected shape {pool_id!r}"

    client_name = ctx.unique_name("sim2real-custom-app-")
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=client_name,
        ExplicitAuthFlows=PASSWORD_ONLY,
        GenerateSecret=False,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))
    assert CLIENT_ID_SHAPE.match(client_id), (
        f"CreateUserPoolClient returned a client id of unexpected shape {client_id!r}"
    )

    username = ctx.unique_name("sim2real-custom-user-")
    password = f"Pw{secrets.token_hex(8)}!Zz9"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    def custom_auth() -> tuple[str, str]:
        return _refusal(lambda: idp.initiate_auth(
            ClientId=client_id, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": username},
        ))

    before = custom_auth()
    assert before == ("InvalidParameterException", "CUSTOM_AUTH is not enabled for the client."), (
        f"CUSTOM_AUTH on a client without ALLOW_CUSTOM_AUTH answered {before!r}"
    )

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=client_name,
        ExplicitAuthFlows=PASSWORD_ONLY + ["ALLOW_CUSTOM_AUTH"],
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == sorted(PASSWORD_ONLY + ["ALLOW_CUSTOM_AUTH"]), (
        f"after the update the client reports auth flows {sorted(flows)!r}"
    )

    after = custom_auth()
    assert after == ("InvalidParameterException", "Custom auth lambda trigger is not configured for the user pool."), (
        f"CUSTOM_AUTH on a client allowing it, in a pool with no define-auth-challenge trigger, answered {after!r}"
    )

    triggers = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["LambdaConfig"]
    assert "DefineAuthChallenge" not in triggers, f"the pool reports triggers {sorted(triggers)!r}"

    signed = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    who = _signed_in_as(idp, signed, "USER_PASSWORD_AUTH on the same client")
    assert who == username, f"USER_PASSWORD_AUTH signed in a different user: {who!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
