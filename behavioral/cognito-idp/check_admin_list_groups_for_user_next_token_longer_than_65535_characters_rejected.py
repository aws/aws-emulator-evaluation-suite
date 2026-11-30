"""admin-list-groups-for-user-next-token-longer-than-65535-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-groups-for-user-next-token-longer-than-65535-characters-rejected"
GROUP = "pagination-bounds"
SERVICES = ["cognito-idp"]

# The length bound the service enforces on the request token.
TOKEN_MAX = 65535


def _failure(fn) -> tuple[str, str]:
    try:
        page = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the page request to be refused; it returned {page!r}")


def _safe_delete(fn, *not_there: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_there:
                raise

    return call


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminListGroupsForUser pages a user's groups one at a time through its own NextToken, and
    refuses a NextToken longer than 65535 characters on length before reading it as a token.
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grptok-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_safe_delete(lambda p=pool: idp.delete_user_pool(UserPoolId=p),
                                "ResourceNotFoundException"))

    member = ctx.unique_name("sim2real-grptok-u-")
    idp.admin_create_user(UserPoolId=pool, Username=member, MessageAction="SUPPRESS")
    ctx.on_cleanup(_safe_delete(
        lambda p=pool, u=member: idp.admin_delete_user(UserPoolId=p, Username=u),
        "UserNotFoundException", "ResourceNotFoundException"))

    wanted = {"sim2real-grptok-alpha", "sim2real-grptok-beta"}
    for group in sorted(wanted):
        idp.create_group(UserPoolId=pool, GroupName=group, Description="sim2real")
        ctx.on_cleanup(_safe_delete(
            lambda p=pool, g=group: idp.delete_group(UserPoolId=p, GroupName=g),
            "ResourceNotFoundException"))
        idp.admin_add_user_to_group(UserPoolId=pool, Username=member, GroupName=group)

    first = idp.admin_list_groups_for_user(UserPoolId=pool, Username=member, Limit=1)
    assert len(first["Groups"]) == 1 and first.get("NextToken"), (
        f"a Limit=1 page held {len(first['Groups'])} group(s), token present={bool(first.get('NextToken'))}"
    )
    second = idp.admin_list_groups_for_user(
        UserPoolId=pool, Username=member, Limit=1, NextToken=first["NextToken"])
    seen = {g["GroupName"] for g in first["Groups"] + second["Groups"]}
    assert seen == wanted and not second.get("NextToken"), (
        f"two pages yielded {sorted(seen)!r}, final token present={bool(second.get('NextToken'))}"
    )

    too_long = "A" * (TOKEN_MAX + 1)
    got = _failure(lambda: idp.admin_list_groups_for_user(
        UserPoolId=pool, Username=member, NextToken=too_long))
    assert got == ("InvalidParameterException",
                   f"1 validation error detected: Value '{too_long}' at 'nextToken' failed to "
                   f"satisfy constraint: Member must have length less than or equal to {TOKEN_MAX}"), (
        f"a {TOKEN_MAX + 1}-character NextToken was answered with {got[0]!r}, "
        f"message of {len(got[1])} characters ending {got[1][-120:]!r}"
    )

    at_limit = _failure(lambda: idp.admin_list_groups_for_user(
        UserPoolId=pool, Username=member, NextToken="A" * TOKEN_MAX))
    assert at_limit == (
        "InvalidParameterException",
        "Provided pagination token is invalid. Check the token and try your request again.",
    ), (
        f"a {TOKEN_MAX}-character NextToken that no page issued was answered with {at_limit[0]!r}, "
        f"message {at_limit[1][:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
