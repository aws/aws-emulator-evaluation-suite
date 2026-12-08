"""user-group-two-users-with-one-user-name-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-group-two-users-with-one-user-name-rejected"
GROUP = "negative-classes"
SERVICES = ["elasticache"]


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
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _seconds(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 120.0))


def _read_group(ec, gid: str) -> dict | None:
    try:
        found = ec.describe_user_groups(UserGroupId=gid)["UserGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise
    return found[0] if found else None


def _until(ctx, ec, gid: str, status: str | None) -> dict | None:
    """Poll the group until it reads ``status`` (None: gone); return the last read."""
    deadline = time.monotonic() + _seconds(ctx, 600.0)
    group = _read_group(ec, gid)
    while (group["Status"] if group else None) != status:
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} never reached {status!r}: {group!r}")
        time.sleep(2)
        group = _read_group(ec, gid)
    return group


def _drop_group(ctx, ec, gid: str) -> None:
    """Delete the group after any transition settles, then wait until it is gone."""
    deadline = time.monotonic() + _seconds(ctx, 600.0)
    group = _read_group(ec, gid)
    while group is not None and group["Status"] != "active":
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} stuck before delete: {group!r}")
        time.sleep(2)
        group = _read_group(ec, gid)
    if group is not None:
        _teardown(lambda: ec.delete_user_group(UserGroupId=gid), "UserGroupNotFound")()
    _until(ctx, ec, gid, None)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A user group refuses two members sharing one user name, on create and on modify, and the
    refused request leaves no group and no added member; a member with its own name is accepted.
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    def make_user(prefix: str, user_name: str) -> str:
        uid = ctx.unique_name(prefix)
        made = ec.create_user(
            UserId=uid, UserName=user_name, Engine="redis",
            AccessString="on ~* +@all", NoPasswordRequired=True, Tags=tag,
        )
        ctx.on_cleanup(_teardown(lambda: ec.delete_user(UserId=uid), "UserNotFound"))
        assert (made["UserId"], made["UserName"]) == (uid, user_name), f"CreateUser answered {made!r}"
        return uid

    first = make_user("sim2real-dn-a-", "default")
    second = make_user("sim2real-dn-b-", "default")
    other_name = ctx.unique_name("sim2real-dn-name-")
    distinct = make_user("sim2real-dn-c-", other_name)
    want = ("DuplicateUserName",
            "User group can't contain users with the same user name. Found conflict for default.")

    refused_id = ctx.unique_name("sim2real-dn-x-")
    # Registered first: a target that wrongly accepts the create still has its group removed.
    ctx.on_cleanup(lambda: _drop_group(ctx, ec, refused_id))
    got = _refusal(lambda: ec.create_user_group(
        UserGroupId=refused_id, Engine="redis", UserIds=[first, second], Tags=tag))
    assert got == want, f"CreateUserGroup with two 'default' users answered {got!r}, expected {want!r}"
    assert _read_group(ec, refused_id) is None, "the refused CreateUserGroup left a group behind"

    gid = ctx.unique_name("sim2real-dn-g-")
    ec.create_user_group(UserGroupId=gid, Engine="redis", UserIds=[first], Tags=tag)
    ctx.on_cleanup(lambda: _drop_group(ctx, ec, gid))
    _until(ctx, ec, gid, "active")

    got = _refusal(lambda: ec.modify_user_group(UserGroupId=gid, UserIdsToAdd=[second]))
    assert got == want, f"ModifyUserGroup adding a second 'default' user answered {got!r}, expected {want!r}"
    after = _read_group(ec, gid)
    assert (after["Status"], sorted(after["UserIds"])) == ("active", [first]), (
        f"the refused ModifyUserGroup changed the group: {after!r}"
    )

    ec.modify_user_group(UserGroupId=gid, UserIdsToAdd=[distinct])
    grown = _until(ctx, ec, gid, "active")
    assert sorted(grown["UserIds"]) == sorted([first, distinct]), (
        f"adding a member with its own user name gave members {grown['UserIds']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
