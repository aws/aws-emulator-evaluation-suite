"""valkey-user-in-redis-user-group-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "valkey-user-in-redis-user-group-rejected"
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


def _code_and_message(fn) -> tuple[str, str]:
    """What ``fn`` was refused with; a call that succeeds raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _masked(got: tuple[str, str], user_id: str) -> tuple[str, str]:
    """The refusal with the run-specific user id replaced by a fixed marker."""
    code, message = got
    return code, message.replace(user_id, "<user-id>")


def _window(ctx, default_s: float) -> float:
    left = ctx.time_left()
    return default_s if left is None else max(30.0, min(default_s, left - 120.0))


def _lookup(ec, gid: str) -> dict | None:
    try:
        groups = ec.describe_user_groups(UserGroupId=gid)["UserGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise
    return groups[0] if groups else None


def _await(ctx, ec, gid: str, status: str | None) -> dict | None:
    """Read the group until its status is ``status`` (None: absent)."""
    deadline = time.monotonic() + _window(ctx, 600.0)
    group = _lookup(ec, gid)
    while (group["Status"] if group else None) != status:
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} did not reach {status!r}: {group!r}")
        time.sleep(2)
        group = _lookup(ec, gid)
    return group


def _retire(ctx, ec, gid: str) -> None:
    """Delete the group once settled, then read until it is absent."""
    deadline = time.monotonic() + _window(ctx, 600.0)
    group = _lookup(ec, gid)
    while group is not None and group["Status"] != "active":
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {gid} never settled for delete: {group!r}")
        time.sleep(2)
        group = _lookup(ec, gid)
    if group is not None:
        _teardown(lambda: ec.delete_user_group(UserGroupId=gid), "UserGroupNotFound")()
    _await(ctx, ec, gid, None)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Redis OSS user group refuses a Valkey-engine user, on create and on modify, and keeps its
    members unchanged; the same Valkey user is accepted into a Valkey user group.
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    def user(prefix: str, user_name: str, engine: str, **auth) -> str:
        uid = ctx.unique_name(prefix)
        made = ec.create_user(UserId=uid, UserName=user_name, Engine=engine,
                              AccessString="on ~* +@all", Tags=tag, **auth)
        ctx.on_cleanup(_teardown(lambda: ec.delete_user(UserId=uid), "UserNotFound"))
        assert (made["UserId"], made["Engine"]) == (uid, engine), f"CreateUser answered {made!r}"
        return uid

    redis_default = user("sim2real-ve-r-", "default", "redis", NoPasswordRequired=True)
    valkey_member = user("sim2real-ve-v-", ctx.unique_name("sim2real-ve-n-"), "valkey",
                         Passwords=[secrets.token_hex(16)])
    want = ("InvalidParameterValue",
            "Valkey user <user-id> cannot be added to user group with engine Redis")

    refused_id = ctx.unique_name("sim2real-ve-x-")
    # Registered first: a target that wrongly accepts the create still has its group removed.
    ctx.on_cleanup(lambda: _retire(ctx, ec, refused_id))
    got = _code_and_message(lambda: ec.create_user_group(
        UserGroupId=refused_id, Engine="redis", UserIds=[redis_default, valkey_member], Tags=tag))
    assert _masked(got, valkey_member) == want, (
        f"CreateUserGroup answered {_masked(got, valkey_member)!r}, expected {want!r}"
    )
    assert _lookup(ec, refused_id) is None, "the refused CreateUserGroup left a group behind"

    redis_group = ctx.unique_name("sim2real-ve-rg-")
    ec.create_user_group(UserGroupId=redis_group, Engine="redis", UserIds=[redis_default], Tags=tag)
    ctx.on_cleanup(lambda: _retire(ctx, ec, redis_group))
    _await(ctx, ec, redis_group, "active")

    got = _code_and_message(
        lambda: ec.modify_user_group(UserGroupId=redis_group, UserIdsToAdd=[valkey_member]))
    assert _masked(got, valkey_member) == want, (
        f"ModifyUserGroup answered {_masked(got, valkey_member)!r}, expected {want!r}"
    )
    kept = _lookup(ec, redis_group)
    assert (kept["Status"], kept["UserIds"]) == ("active", [redis_default]), (
        f"the refused ModifyUserGroup changed the Redis OSS group: {kept!r}"
    )

    valkey_group = ctx.unique_name("sim2real-ve-vg-")
    ec.create_user_group(UserGroupId=valkey_group, Engine="valkey", UserIds=[valkey_member], Tags=tag)
    ctx.on_cleanup(lambda: _retire(ctx, ec, valkey_group))
    accepted = _await(ctx, ec, valkey_group, "active")
    assert (accepted["Engine"], accepted["UserIds"]) == ("valkey", [valkey_member]), (
        f"the Valkey user group reads {accepted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
