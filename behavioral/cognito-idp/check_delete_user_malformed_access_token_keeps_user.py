"""delete-user-malformed-access-token-keeps-user."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-malformed-access-token-keeps-user"
GROUP = "user-self-service"
SERVICES = ["cognito-idp"]

_TOKEN_PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'accessToken' failed to satisfy constraint: "
    "Member must satisfy regular expression pattern: [A-Za-z0-9-_=.]+"
)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """DeleteUser with an access token outside its pattern is refused with InvalidParameterException
    and leaves the user present and signed in; the untouched token deletes the user, and its
    token then answers UserNotFoundException."""
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(PoolName=ctx.unique_name("sim2real-behav-deluser-"))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    app_client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="self-service-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "member-" + secrets.token_hex(4)
    password = "Pw1!" + secrets.token_urlsafe(12)
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password, Permanent=True)

    tokens = idp.initiate_auth(
        ClientId=app_client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    access_token = tokens["AccessToken"]

    # Positive control: the token authorizes a self-service read of its own user.
    me = idp.get_user(AccessToken=access_token)
    assert me["Username"] == username, f"GetUser with a fresh access token named {me['Username']!r}"

    # Break exactly one thing: a trailing character the token pattern does not allow.
    refused = _refusal(lambda: idp.delete_user(AccessToken=access_token + "!"))
    assert refused == ("InvalidParameterException", _TOKEN_PATTERN_REFUSAL), (
        f"DeleteUser with a pattern-violating token answered {refused!r}"
    )

    # Effect absent: the user is still in the pool, confirmed, and still signed in.
    still_there = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    assert still_there["UserStatus"] == "CONFIRMED", (
        f"after the refused DeleteUser the user's status is {still_there['UserStatus']!r}"
    )
    again = idp.get_user(AccessToken=access_token)
    assert again["Username"] == username, (
        f"after the refused DeleteUser the original token resolves to {again['Username']!r}"
    )

    # The legal neighbour: the untouched token deletes the user.
    idp.delete_user(AccessToken=access_token)

    gone = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=username))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"AdminGetUser after DeleteUser answered {gone!r}"
    )
    dead_token = _refusal(lambda: idp.get_user(AccessToken=access_token))
    assert dead_token == ("UserNotFoundException", "User does not exist."), (
        f"GetUser with the deleted user's access token answered {dead_token!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
