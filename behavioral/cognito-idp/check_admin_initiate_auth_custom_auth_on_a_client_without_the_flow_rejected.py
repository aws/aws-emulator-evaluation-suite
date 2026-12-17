"""admin-initiate-auth-custom-auth-on-a-client-without-the-flow-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-initiate-auth-custom-auth-on-a-client-without-the-flow-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_PASSWORD = "Server-Side-Flow-63"
_BASE_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
_FLOW_OFF = ("InvalidParameterException", "CUSTOM_AUTH is not enabled for the client.")
_NO_TRIGGER = ("InvalidParameterException", "Custom auth lambda trigger is not configured for the user pool.")


def _gone(undo, *codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming its keys."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth with CUSTOM_AUTH is refused on a client lacking ALLOW_CUSTOM_AUTH while
    the password flow on that client signs in; allowing the flow moves the refusal to the trigger.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-admcustom-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-admcustom-app", GenerateSecret=False,
        ExplicitAuthFlows=_BASE_FLOWS,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_gone(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    user = ctx.unique_name("adm-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASSWORD, Permanent=True)

    signed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASSWORD},
    )
    tokens = signed.get("AuthenticationResult") or {}
    assert "AccessToken" in tokens, f"the password flow returned {sorted(signed)!r}, not tokens"
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, f"the password-flow token resolves to {me['Username']!r}"

    def custom() -> tuple[str, str]:
        return _refused(lambda: idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="CUSTOM_AUTH",
            AuthParameters={"USERNAME": user},
        ))

    got = custom()
    assert got == _FLOW_OFF, f"CUSTOM_AUTH on the client without the flow gave {got!r}, expected {_FLOW_OFF!r}"
    state = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    assert (state["UserStatus"], state["Enabled"]) == ("CONFIRMED", True), (
        f"after the refusal the user is {state['UserStatus']!r}, Enabled={state['Enabled']!r}"
    )

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=_BASE_FLOWS + ["ALLOW_CUSTOM_AUTH"]
    )
    flows = idp.describe_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id
    )["UserPoolClient"]["ExplicitAuthFlows"]
    assert sorted(flows) == sorted(_BASE_FLOWS + ["ALLOW_CUSTOM_AUTH"]), f"the client allows {sorted(flows)!r}"
    got = custom()
    assert got == _NO_TRIGGER, f"CUSTOM_AUTH once the client allows it gave {got!r}, expected {_NO_TRIGGER!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
