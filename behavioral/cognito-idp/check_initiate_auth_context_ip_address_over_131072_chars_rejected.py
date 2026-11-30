"""initiate-auth-context-ip-address-over-131072-chars-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-context-ip-address-over-131072-chars-rejected"
GROUP = "user-context-data"
SERVICES = ["cognito-idp"]

IP_MAX = 131072


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the refused call; a call that succeeds fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(got)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A sign-in whose UserContextData.IpAddress is 131072 characters issues working tokens, while one
    character more is refused as a length violation and issues none.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ctxip-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="ctx-ip-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException"))

    username = ctx.unique_name("sim2real-signer-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
                             "UserNotFoundException"))
    password = "Pw1!" + secrets.token_urlsafe(12)
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    def sign_in(ip_address: str):
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
            UserContextData={"IpAddress": ip_address},
        )

    at_limit = sign_in("7" * IP_MAX)
    result = at_limit.get("AuthenticationResult")
    assert result is not None, (
        f"a {IP_MAX}-character IpAddress returned no tokens; got keys {sorted(at_limit)!r}")
    me = idp.get_user(AccessToken=result["AccessToken"])
    assert me["Username"] == username, (
        f"the access token from the at-limit sign-in names user {me['Username']!r}, "
        f"expected the user that signed in")

    empty = sign_in("")
    assert "AuthenticationResult" in empty, (
        f"an empty IpAddress, the documented minimum length, returned keys {sorted(empty)!r}")

    code, message = _refusal(lambda: sign_in("7" * (IP_MAX + 1)))
    assert (code, message) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'userContextData.ipAddress' failed to satisfy "
        f"constraint: Member must have length less than or equal to {IP_MAX}",
    ), f"a {IP_MAX + 1}-character IpAddress gave {code!r}: {message!r}"

    after = sign_in("192.0.2.44")
    assert "AuthenticationResult" in after, (
        f"a plain IpAddress after the refusal returned keys {sorted(after)!r}, expected tokens")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
