"""verify-user-attribute-after-user-deleted-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-user-attribute-after-user-deleted-rejected"
GROUP = "user-self-service"
SERVICES = ["cognito-idp"]

_SECRET = "Harbor-Pebble-77"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but it succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo`` and raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """VerifyUserAttribute with an unexpired access token whose user was deleted fails with
    UserNotFoundException, while a live user's identical call reaches code checking, and the
    deleted user stays absent from the pool."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-verify-gone-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-verify-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
            "ResourceNotFoundException",
        )
    )

    tokens = {}
    for username in ("leaving-member", "staying-member"):
        idp.admin_create_user(
            UserPoolId=pool_id,
            Username=username,
            MessageAction="SUPPRESS",
            UserAttributes=[
                {"Name": "email", "Value": "success@simulator.amazonses.com"},
                {"Name": "email_verified", "Value": "false"},
            ],
        )
        idp.admin_set_user_password(
            UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
        )
        tokens[username] = idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=client_id,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
        )["AuthenticationResult"]["AccessToken"]

    me = idp.get_user(AccessToken=tokens["leaving-member"])
    assert me["Username"] == "leaving-member", f"GetUser before deletion named {me['Username']!r}"

    # Legal neighbour: for a live user the same call gets past the user lookup to the code check,
    # which refuses because no verification code was ever requested.
    live = _refusal(
        lambda: idp.verify_user_attribute(
            AccessToken=tokens["staying-member"], AttributeName="email", Code="000000"
        )
    )
    assert live == (
        "ExpiredCodeException",
        "Invalid code provided, please request a code again.",
    ), f"VerifyUserAttribute with a wrong code for a live user answered {live!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username="leaving-member")

    gone = _refusal(
        lambda: idp.verify_user_attribute(
            AccessToken=tokens["leaving-member"], AttributeName="email", Code="000000"
        )
    )
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"VerifyUserAttribute with a deleted user's token answered {gone!r}"
    )

    lookup = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="leaving-member"))
    assert lookup == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser for the deleted user answered {lookup!r}"
    )
    staying = idp.admin_get_user(UserPoolId=pool_id, Username="staying-member")
    verified = {a["Name"]: a["Value"] for a in staying["UserAttributes"]}.get("email_verified")
    assert verified == "false", f"the live user's email_verified became {verified!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
