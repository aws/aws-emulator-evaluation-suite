"""add-user-to-group-username-over-128-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-user-to-group-username-over-128-chars-rejected"
GROUP = "group-membership"
SERVICES = ["cognito-idp"]

_MAX_USERNAME = 128


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _members(idp, pool_id, group):
    names = []
    for page in idp.get_paginator("list_users_in_group").paginate(
        UserPoolId=pool_id, GroupName=group
    ):
        names.extend(u["Username"] for u in page["Users"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminAddUserToGroup adds a user whose name is exactly 128 characters, and refuses a
    129-character Username on its length before any lookup, leaving the group unchanged."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grpname-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))

    group = "reviewers"
    idp.create_group(UserPoolId=pool_id, GroupName=group, Description="sim2real membership")

    at_limit = "m" * _MAX_USERNAME
    idp.admin_create_user(UserPoolId=pool_id, Username=at_limit, MessageAction="SUPPRESS")

    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=at_limit, GroupName=group)
    held = [
        g["GroupName"]
        for g in idp.admin_list_groups_for_user(UserPoolId=pool_id, Username=at_limit)["Groups"]
    ]
    assert held == [group], f"the 128-character user belongs to {held!r}, expected [{group!r}]"

    over = "m" * (_MAX_USERNAME + 1)
    got = _refusal(
        lambda: idp.admin_add_user_to_group(UserPoolId=pool_id, Username=over, GroupName=group)
    )
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'username' failed to satisfy constraint: "
        f"Member must have length less than or equal to {_MAX_USERNAME}",
    )
    assert got == want, f"a 129-character Username was answered {got!r}, expected {want!r}"

    members = _members(idp, pool_id, group)
    assert members == [at_limit], (
        f"after the refusal the group holds {len(members)} member(s) of lengths "
        f"{[len(m) for m in members]!r}, expected only the 128-character user"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
