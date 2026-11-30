"""app-client-hundred-and-first-callback-url-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "app-client-hundred-and-first-callback-url-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


def _urls(count: int, path: str) -> list[str]:
    return [f"https://example.com/{path}/{i}" for i in range(1, count + 1)]


def _refusal_of(call):
    """``(code, message)`` raised by ``call``; returning normally fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {sorted(out)!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An app client takes at most 100 callback URLs and 100 sign-out URLs: 100 of each are stored
    as sent, and 101 of either are refused on create and on update without changing the client.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    label = ctx.unique_name("sim2real-cburl")
    pool_id = idp.create_user_pool(PoolName=f"{label}-pool", UserPoolTags={"sim2real": CHECK})[
        "UserPool"
    ]["Id"]

    def delete_pool() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    ctx.on_cleanup(delete_pool)

    def too_many(member: str, urls: list[str]) -> tuple[str, str]:
        # The validation message echoes the whole list it refused.
        return (
            "InvalidParameterException",
            f"1 validation error detected: Value '[{', '.join(urls)}]' at '{member}' failed to "
            "satisfy constraint: Member must have length less than or equal to 100",
        )

    over = f"{label}-over"
    got = _refusal_of(
        lambda: idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=over, CallbackURLs=_urls(101, "cb")
        )
    )
    assert got == too_many("callbackURLs", _urls(101, "cb")), f"CreateUserPoolClient with 101 callback URLs: {got[0]!r} {got[1][-120:]!r}"
    names = [
        c["ClientName"]
        for page in idp.get_paginator("list_user_pool_clients").paginate(UserPoolId=pool_id)
        for c in page["UserPoolClients"]
    ]
    assert over not in names, f"the refused client is listed among {names!r}"

    signout_over = f"{label}-signout-over"
    got = _refusal_of(
        lambda: idp.create_user_pool_client(
            UserPoolId=pool_id, ClientName=signout_over, LogoutURLs=_urls(101, "out")
        )
    )
    assert got == too_many("logoutURLs", _urls(101, "out")), f"CreateUserPoolClient with 101 sign-out URLs: {got[0]!r} {got[1][-120:]!r}"
    names = [
        c["ClientName"]
        for page in idp.get_paginator("list_user_pool_clients").paginate(UserPoolId=pool_id)
        for c in page["UserPoolClients"]
    ]
    assert signout_over not in names, f"the client refused for its sign-out URLs is listed among {names!r}"

    full = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=f"{label}-full",
        CallbackURLs=_urls(100, "cb"),
        LogoutURLs=_urls(100, "out"),
    )["UserPoolClient"]
    client_id = full["ClientId"]
    seen = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert sorted(seen["CallbackURLs"]) == sorted(_urls(100, "cb")), (
        f"100 callback URLs were stored as {len(seen['CallbackURLs'])} entries"
    )
    assert sorted(seen["LogoutURLs"]) == sorted(_urls(100, "out")), (
        f"100 sign-out URLs were stored as {len(seen['LogoutURLs'])} entries"
    )

    got = _refusal_of(
        lambda: idp.update_user_pool_client(
            UserPoolId=pool_id,
            ClientId=client_id,
            ClientName=f"{label}-full",
            CallbackURLs=_urls(101, "cb"),
            LogoutURLs=_urls(100, "out"),
        )
    )
    assert got == too_many("callbackURLs", _urls(101, "cb")), f"UpdateUserPoolClient to 101 callback URLs: {got[0]!r} {got[1][-120:]!r}"

    got = _refusal_of(
        lambda: idp.update_user_pool_client(
            UserPoolId=pool_id,
            ClientId=client_id,
            ClientName=f"{label}-full",
            CallbackURLs=_urls(100, "cb"),
            LogoutURLs=_urls(101, "out"),
        )
    )
    assert got == too_many("logoutURLs", _urls(101, "out")), f"UpdateUserPoolClient to 101 sign-out URLs: {got[0]!r} {got[1][-120:]!r}"

    kept = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert (len(kept["CallbackURLs"]), len(kept["LogoutURLs"])) == (100, 100), (
        f"refused updates left {len(kept['CallbackURLs'])} callback and "
        f"{len(kept['LogoutURLs'])} sign-out URLs"
    )
    assert "https://example.com/cb/101" not in kept["CallbackURLs"], (
        "the 101st callback URL of a refused update was stored"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
