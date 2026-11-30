"""deleted-app-client-refresh-token-rejected-while-a-sibling-client-still-refreshes."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-app-client-refresh-token-rejected-while-a-sibling-client-still-refreshes"
GROUP = "tokens"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _drop_client(idp, pool_id, client_id):
    def undo() -> None:
        try:
            idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refresh(idp, pool_id, client_id, token):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": token},
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Once an app client is deleted, a refresh token it issued no longer refreshes through it,
    while a refresh token the same user holds from a sibling client in the pool still does.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-clientgone"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    flows = ["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
    doomed = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-doomed-app", ExplicitAuthFlows=flows,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop_client(idp, pool_id, doomed))
    kept = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-kept-app", ExplicitAuthFlows=flows,
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop_client(idp, pool_id, kept))

    user = ctx.unique_name("sim2real-dual")
    secret = "Tidepool-Lantern-73"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=secret,
                                Permanent=True)

    refresh = {}
    for cid in (doomed, kept):
        signed = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=cid, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": secret},
        )["AuthenticationResult"]
        refresh[cid] = signed["RefreshToken"]

    warm = _refresh(idp, pool_id, doomed, refresh[doomed])["AuthenticationResult"]
    assert "AccessToken" in warm, f"refresh before the delete returned {sorted(warm)!r}"

    idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=doomed)

    got = _refusal(lambda: idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=doomed))
    assert got == ("ResourceNotFoundException", "User pool client does not exist."), (
        f"describing the deleted client was answered {got!r}"
    )
    got = _refusal(lambda: _refresh(idp, pool_id, doomed, refresh[doomed]))
    assert got == ("ResourceNotFoundException", f"User pool client {doomed} does not exist."), (
        f"refreshing through the deleted client was answered {got!r}"
    )

    fresh = _refresh(idp, pool_id, kept, refresh[kept])["AuthenticationResult"]
    me = idp.get_user(AccessToken=fresh["AccessToken"])["Username"]
    assert me == user, f"the sibling client's refreshed token resolves to {me!r}, expected {user!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
