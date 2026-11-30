"""user-password-auth-refused-on-a-client-without-the-flow."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-password-auth-refused-on-a-client-without-the-flow"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Plain-Flow-7Rw#mq"
WITHOUT_PASSWORD_FLOW = ["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
WITH_PASSWORD_FLOW = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


def _refusal(call):
    """``(code, message)`` of a refused call; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop(cleanup, *gone):
    def undo():
        try:
            cleanup()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """InitiateAuth USER_PASSWORD_AUTH is refused while the app client omits ALLOW_USER_PASSWORD_AUTH,
    issues working tokens once the client allows it, and is refused again when the flow is withdrawn.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-upaflow-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-upaflow-app-"),
        ExplicitAuthFlows=WITHOUT_PASSWORD_FLOW,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    member = ctx.unique_name("member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=member),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=SECRET, Permanent=True)

    def sign_in():
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": member, "PASSWORD": SECRET},
        )

    expected = ("InvalidParameterException", "USER_PASSWORD_AUTH flow not enabled for this client")
    got = _refusal(sign_in)
    assert got == expected, f"USER_PASSWORD_AUTH on a client without the flow answered {got!r}, expected {expected!r}"

    state = idp.admin_get_user(UserPoolId=pool_id, Username=member)
    assert state["UserStatus"] == "CONFIRMED" and state["Enabled"] is True, (
        f"the refused sign-in changed the user: status {state['UserStatus']!r}, enabled {state['Enabled']!r}"
    )

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=WITH_PASSWORD_FLOW)
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == sorted(WITH_PASSWORD_FLOW), f"the client reads back flows {sorted(flows)!r}"

    granted = sign_in()
    assert "ChallengeName" not in granted, f"the allowed sign-in returned a challenge: {granted.get('ChallengeName')!r}"
    tokens = granted["AuthenticationResult"]
    profile = idp.get_user(AccessToken=tokens["AccessToken"])
    assert profile["Username"] == member, (
        f"the issued access token resolves to {profile['Username']!r}, not the user who signed in"
    )

    idp.update_user_pool_client(UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=WITHOUT_PASSWORD_FLOW)
    again = _refusal(sign_in)
    assert again == expected, f"after the flow was withdrawn USER_PASSWORD_AUTH answered {again!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
