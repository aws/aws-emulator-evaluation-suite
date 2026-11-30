"""initiate-auth-custom-auth-on-a-client-without-allow-custom-auth-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-custom-auth-on-a-client-without-allow-custom-auth-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Tq7#vRm2-Lw9pXz!"
WITHOUT_CUSTOM = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
WITH_CUSTOM = WITHOUT_CUSTOM + ["ALLOW_CUSTOM_AUTH"]


def _refusal(fn):
    """(code, message, response) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message"), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _gone(code: str):
    def wrap(undo):
        def call() -> None:
            try:
                undo()
            except ClientError as exc:
                if exc.response["Error"]["Code"] != code:
                    raise
        return call
    return wrap


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth with CUSTOM_AUTH on an app client whose ExplicitAuthFlows omit ALLOW_CUSTOM_AUTH
    is refused as a flow the client does not enable, issues no tokens, and the same client still
    signs the user in with an allowed flow; once allowed, the flow gate no longer refuses it.
    """
    idp = ctx.client("cognito-idp")
    gone = _gone("ResourceNotFoundException")

    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ca-gate-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": "custom-auth-gate"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(gone(lambda: idp.delete_user_pool(UserPoolId=pool)))

    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName=ctx.unique_name("sim2real-ca-app-"),
        GenerateSecret=False,
        ExplicitAuthFlows=list(WITHOUT_CUSTOM),
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(gone(lambda: idp.delete_user_pool_client(UserPoolId=pool, ClientId=app)))

    person = ctx.unique_name("sim2real-ca-user-")
    idp.admin_create_user(UserPoolId=pool, Username=person, MessageAction="SUPPRESS")
    ctx.on_cleanup(gone(lambda: idp.admin_delete_user(UserPoolId=pool, Username=person)))
    idp.admin_set_user_password(UserPoolId=pool, Username=person, Password=SECRET, Permanent=True)

    # Positive control on the very same client: an enabled flow signs the user in.
    signed = idp.initiate_auth(
        ClientId=app,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": person, "PASSWORD": SECRET},
    )
    access = signed.get("AuthenticationResult", {}).get("AccessToken")
    assert access, f"USER_PASSWORD_AUTH on the client returned no access token: {sorted(signed)!r}"
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == person, f"the access token resolved to {me['Username']!r}"

    code, message, response = _refusal(
        lambda: idp.initiate_auth(
            ClientId=app, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": person}
        )
    )
    assert (code, message) == ("InvalidParameterException", "CUSTOM_AUTH is not enabled for the client."), (
        f"CUSTOM_AUTH on a client without ALLOW_CUSTOM_AUTH answered {code!r}: {message!r}"
    )
    assert "AuthenticationResult" not in response and "Session" not in response, (
        f"the refused CUSTOM_AUTH carried a session or tokens: {sorted(response)!r}"
    )

    state = idp.admin_get_user(UserPoolId=pool, Username=person)
    assert (state["UserStatus"], state["Enabled"]) == ("CONFIRMED", True), (
        f"the refused flow changed the user: status {state['UserStatus']!r}, enabled {state['Enabled']!r}"
    )

    idp.update_user_pool_client(UserPoolId=pool, ClientId=app, ExplicitAuthFlows=list(WITH_CUSTOM))
    flows = idp.describe_user_pool_client(UserPoolId=pool, ClientId=app)["UserPoolClient"][
        "ExplicitAuthFlows"
    ]
    assert sorted(flows) == sorted(WITH_CUSTOM), f"the client now allows {sorted(flows)!r}"

    # With the flow allowed, the pool's missing custom-auth trigger is what answers instead.
    code, message, _ = _refusal(
        lambda: idp.initiate_auth(
            ClientId=app, AuthFlow="CUSTOM_AUTH", AuthParameters={"USERNAME": person}
        )
    )
    assert (code, message) == (
        "InvalidParameterException",
        "Custom auth lambda trigger is not configured for the user pool.",
    ), (
        f"CUSTOM_AUTH on a client that allows it answered {code!r}: {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
