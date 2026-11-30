"""custom-auth-flow-rejected-on-client-without-allow-custom-auth."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-auth-flow-rejected-on-client-without-allow-custom-auth"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of a refused call; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _gone_ok(undo):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth CUSTOM_AUTH on an app client whose ExplicitAuthFlows lack ALLOW_CUSTOM_AUTH is
    refused by the client gate, the refusal itself showing no tokens were issued, while the client's
    allowed password flow signs the same user in and a twin client allowing custom auth passes it."""
    idp = ctx.client("cognito-idp")
    pool_name = ctx.unique_name("sim2real-cauth-pool-")
    pool_id = idp.create_user_pool(
        PoolName=pool_name, UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id)))

    gated = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="password-only",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=gated)))
    twin = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="custom-allowed",
        ExplicitAuthFlows=["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone_ok(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=twin)))

    user = ctx.unique_name("cauth-user-")
    secret = ctx.unique_name("Cu-") + "Zz9!"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone_ok(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user)))
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=user, Password=secret, Permanent=True)

    signed_in = idp.initiate_auth(
        ClientId=gated, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": secret},
    )
    access = signed_in.get("AuthenticationResult", {}).get("AccessToken")
    assert access, f"the allowed password flow issued no access token: {signed_in!r}"
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == user, f"the password-flow token names {me['Username']!r}, not the user"

    code, message = _refusal(lambda: idp.initiate_auth(
        ClientId=gated, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": user},
    ))
    assert (code, message) == (
        "InvalidParameterException", "CUSTOM_AUTH is not enabled for the client."
    ), f"CUSTOM_AUTH on the password-only client answered {code!r} {message!r}"

    flows = idp.describe_user_pool_client(
        UserPoolId=pool_id, ClientId=gated)["UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH"], (
        f"the refused request changed the client's flows to {sorted(flows)!r}"
    )

    twin_code, twin_message = _refusal(lambda: idp.initiate_auth(
        ClientId=twin, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": user},
    ))
    assert (twin_code, twin_message) == (
        "InvalidParameterException",
        "Custom auth lambda trigger is not configured for the user pool.",
    ), (
        f"CUSTOM_AUTH on the client that allows it answered {twin_code!r} {twin_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
