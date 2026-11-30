"""update-user-attributes-rejects-a-token-whose-username-is-now-unconfirmed."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-rejects-a-token-whose-username-is-now-unconfirmed"
GROUP = "token-state"
SERVICES = ["cognito-idp"]

_SECRET = "Hd4$wNq8!rBx2Lm"
_TAGS = {"sim2real": "update-attributes-unconfirmed"}
_UNCONFIRMED = ("UserNotConfirmedException", "User is not confirmed.")
_INVALID = ("NotAuthorizedException", "Invalid access token.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the refusal ``fn()`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _given_name(c, pool_id: str, username: str):
    attrs = c.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get("given_name")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A token issued before its username was deleted and signed up again unconfirmed is refused by
    UpdateUserAttributes with UserNotConfirmedException, then as invalid once that user is confirmed;
    it never writes to the new user, whose own token does.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UpdateUserAttributes.html
    """
    c = ctx.client("cognito-idp")
    pool_id = c.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uua-pool-"), UserPoolTags=_TAGS,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: c.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = c.create_user_pool_client(
        UserPoolId=pool_id, ClientName="attr-client", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    def sign_in(username: str) -> str:
        return c.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": _SECRET},
        )["AuthenticationResult"]["AccessToken"]

    def set_name(token: str, value: str):
        return lambda: c.update_user_attributes(
            AccessToken=token, UserAttributes=[{"Name": "given_name", "Value": value}])

    username = ctx.unique_name("sim2real-uua-")
    c.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    c.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=_SECRET,
                              Permanent=True)
    old_token = sign_in(username)
    set_name(old_token, "Alpha")()
    first = _given_name(c, pool_id, username)
    assert first == "Alpha", f"the confirmed user's own update left given_name {first!r}"

    c.admin_delete_user(UserPoolId=pool_id, Username=username)
    c.sign_up(ClientId=client_id, Username=username, Password=_SECRET)
    status = c.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]
    assert status == "UNCONFIRMED", f"the re-signed-up user is {status!r}, expected UNCONFIRMED"

    got = _refusal(set_name(old_token, "Beta"))
    assert got == _UNCONFIRMED, f"the old token on an unconfirmed username gave {got!r}"
    after = _given_name(c, pool_id, username)
    assert after is None, f"the refused update still wrote given_name {after!r} to the new user"

    c.admin_confirm_sign_up(UserPoolId=pool_id, Username=username)
    got = _refusal(set_name(old_token, "Gamma"))
    assert got == _INVALID, f"the old token on the confirmed new user gave {got!r}"
    after = _given_name(c, pool_id, username)
    assert after is None, f"the old token wrote given_name {after!r} to the confirmed new user"

    set_name(sign_in(username), "Delta")()
    final = _given_name(c, pool_id, username)
    assert final == "Delta", f"the new user's own token left given_name {final!r}, expected 'Delta'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
