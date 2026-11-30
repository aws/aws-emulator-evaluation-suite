"""update-user-attributes-token-of-deleted-app-client-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-token-of-deleted-app-client-rejected"
GROUP = "self-service-attributes"
SERVICES = ["cognito-idp"]

_FLOWS = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]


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
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message"),
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _name_attr(cip, pool_id: str, username: str):
    attrs = cip.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get("name")


def _sign_in(cip, pool_id: str, client_id: str, username: str, password: str) -> str:
    resp = cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return resp["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access token whose app client was deleted can no longer update the user's attributes:
    UpdateUserAttributes answers ResourceNotFoundException naming the client, the stored value
    stays, and a token from a live client of the same pool still updates it.
    """
    cip = ctx.client("cognito-idp")
    password = "Ua1-" + secrets.token_urlsafe(18)

    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-uua-"),
        Policies={"PasswordPolicy": {"MinimumLength": 8}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: cip.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    retired = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="retired-client", ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=retired),
            "ResourceNotFoundException",
        )
    )
    live = cip.create_user_pool_client(
        UserPoolId=pool_id, ClientName="live-client", ExplicitAuthFlows=_FLOWS
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(
        _teardown(
            lambda: cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=live),
            "ResourceNotFoundException",
        )
    )

    username = "attribute-owner"
    cip.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: cip.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    cip.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )

    retired_token = _sign_in(cip, pool_id, retired, username, password)
    cip.update_user_attributes(
        AccessToken=retired_token, UserAttributes=[{"Name": "name", "Value": "first value"}]
    )
    stored = _name_attr(cip, pool_id, username)
    assert stored == "first value", f"self-service update was not stored: name is {stored!r}"

    live_token = _sign_in(cip, pool_id, live, username, password)
    cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=retired)

    got = _refusal(
        lambda: cip.update_user_attributes(
            AccessToken=retired_token,
            UserAttributes=[{"Name": "name", "Value": "second value"}],
        )
    )
    want = ("ResourceNotFoundException", f"User pool client {retired} does not exist.", 400)
    assert got == want, f"update through the deleted client's token answered {got!r}, want {want!r}"

    stored = _name_attr(cip, pool_id, username)
    assert stored == "first value", f"the refused update still changed name to {stored!r}"

    cip.update_user_attributes(
        AccessToken=live_token, UserAttributes=[{"Name": "name", "Value": "second value"}]
    )
    stored = _name_attr(cip, pool_id, username)
    assert stored == "second value", (
        f"the live client's token did not update the attribute: name is {stored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
