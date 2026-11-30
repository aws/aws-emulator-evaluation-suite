"""admin-list-groups-for-user-whitespace-next-token-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-list-groups-for-user-whitespace-next-token-rejected"
GROUP = "groups"
SERVICES = ["cognito-idp"]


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _pattern_message(token: str) -> str:
    return (
        f"1 validation error detected: Value '{token}' at 'nextToken' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: [\\S]+"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A NextToken that AdminListGroupsForUser issued resumes the listing at the user's other group;
    the same token with whitespace spliced in is refused and does not spoil the real one.
    """
    idp = ctx.client("cognito-idp")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grouptoken-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    username = ctx.unique_name("sim2real-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(
        _teardown(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
        )
    )

    groups = sorted(ctx.unique_name(f"sim2real-team{n}-") for n in (1, 2))
    for group in groups:
        idp.create_group(UserPoolId=pool_id, GroupName=group, Description="paging subject")
        ctx.on_cleanup(
            _teardown(
                lambda g=group: idp.delete_group(UserPoolId=pool_id, GroupName=g),
                "ResourceNotFoundException",
            )
        )
        idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=group)

    first = idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=username, Limit=1)
    assert len(first["Groups"]) == 1, f"a Limit=1 page held {len(first['Groups'])} groups"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"a page of one of two groups carried NextToken {token!r}"
    blanks = sum(ch.isspace() for ch in token)
    assert blanks == 0, f"the issued NextToken holds {blanks} whitespace characters"

    spoiled = f"{token[: len(token) // 2]} {token[len(token) // 2 :]}"
    got = _refusal(
        lambda: idp.admin_list_groups_for_user(
            UserPoolId=pool_id, Username=username, Limit=1, NextToken=spoiled
        )
    )
    want = ("InvalidParameterException", _pattern_message(spoiled))
    assert got == want, f"a NextToken with a space spliced in gave {got[0]!r}: {got[1][-160:]!r}"

    second = idp.admin_list_groups_for_user(
        UserPoolId=pool_id, Username=username, Limit=1, NextToken=token
    )
    seen = sorted(g["GroupName"] for g in first["Groups"] + second["Groups"])
    assert seen == groups, f"the two pages listed {seen!r}, expected each of {groups!r} once"
    assert "NextToken" not in second, "the last page still carried a NextToken"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
