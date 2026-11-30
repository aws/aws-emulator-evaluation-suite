"""admin-remove-user-from-group-overlong-group-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-remove-user-from-group-overlong-group-name-rejected"
GROUP = "group-membership"
SERVICES = ["cognito-idp"]

_LONGEST_GROUP = "Q" * 128


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _quietly_gone(undo, *gone_codes: str):
    """A cleanup that tolerates only ``gone_codes`` and raises on any other error."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _groups_of(idp, pool_id: str, username: str) -> set[str]:
    names: set[str] = set()
    for page in idp.get_paginator("admin_list_groups_for_user").paginate(
        UserPoolId=pool_id, Username=username
    ):
        names.update(g["GroupName"] for g in page["Groups"])
    return names


def _members_of(idp, pool_id: str, group: str) -> set[str]:
    names: set[str] = set()
    for page in idp.get_paginator("list_users_in_group").paginate(
        UserPoolId=pool_id, GroupName=group
    ):
        names.update(u["Username"] for u in page["Users"])
    return names


def _settle(read, want, what: str, attempts: int = 10):
    """Re-read until ``read()`` equals ``want``; raises quoting the last value otherwise."""
    seen = None
    for n in range(attempts):
        seen = read()
        if seen == want:
            return seen
        time.sleep(min(2**n, 8) * 0.5)
    raise AssertionError(f"{what}: expected {want!r}, last read {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group name one character past the 128 limit is refused and the membership survives;
    the same removal with the 128-character name succeeds and the user leaves the group.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-grp-rm-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_quietly_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                                 "ResourceNotFoundException"))

    idp.create_group(UserPoolId=pool_id, GroupName=_LONGEST_GROUP)
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.delete_group(UserPoolId=pool_id, GroupName=_LONGEST_GROUP),
        "ResourceNotFoundException"))

    username = "mary.major"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_quietly_gone(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException"))

    idp.admin_add_user_to_group(UserPoolId=pool_id, Username=username, GroupName=_LONGEST_GROUP)
    _settle(lambda: _groups_of(idp, pool_id, username), {_LONGEST_GROUP},
            "groups of the user after joining the 128-character group")

    overlong = _LONGEST_GROUP + "Q"
    got = _refusal(lambda: idp.admin_remove_user_from_group(
        UserPoolId=pool_id, Username=username, GroupName=overlong))
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{overlong}' at 'groupName' failed to satisfy "
        "constraint: Member must have length less than or equal to 128",
    )
    assert got == want, f"removal with a 129-character group name answered {got!r}, want {want!r}"

    groups = _groups_of(idp, pool_id, username)
    assert groups == {_LONGEST_GROUP}, (
        f"after the refused removal the user belongs to {groups!r}, want only the 128-char group"
    )
    members = _members_of(idp, pool_id, _LONGEST_GROUP)
    assert members == {username}, f"the group lists members {members!r}, want {[username]!r}"

    idp.admin_remove_user_from_group(
        UserPoolId=pool_id, Username=username, GroupName=_LONGEST_GROUP)
    _settle(lambda: _groups_of(idp, pool_id, username), set(),
            "groups of the user after removal with the 128-character name")
    _settle(lambda: _members_of(idp, pool_id, _LONGEST_GROUP), set(),
            "members of the 128-character group after removal")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
