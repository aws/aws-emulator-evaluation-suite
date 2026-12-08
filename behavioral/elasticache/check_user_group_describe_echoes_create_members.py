"""user-group-describe-echoes-create-members."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-group-describe-echoes-create-members"
GROUP = "representation"
SERVICES = ["elasticache"]


def _drop(fn, *gone: str):
    """A teardown calling ``fn``; only the resource's own not-found codes count as already gone."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(30.0, min(cap, left / 3))


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; read first, back off from 2 s; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _user(ec, user_id: str) -> dict | None:
    try:
        return ec.describe_users(UserId=user_id)["Users"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserNotFound":
            return None
        raise


def _group(ec, group_id: str) -> dict | None:
    try:
        return ec.describe_user_groups(UserGroupId=group_id)["UserGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise


def _delete_user(ec, user_id: str, budget_s: float) -> None:
    ec.delete_user(UserId=user_id)
    _until(lambda: _user(ec, user_id), lambda u: u is None, f"user {user_id} gone", budget_s)


def _delete_group(ec, group_id: str, budget_s: float) -> None:
    ec.delete_user_group(UserGroupId=group_id)
    _until(lambda: _group(ec, group_id), lambda g: g is None, f"user group {group_id} gone", budget_s)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUserGroups returns the UserGroupId, Engine and UserIds a CreateUserGroup set, once the
    group is active, with an ARN naming the group and no cache attached to it.
    """
    ec = ctx.client("elasticache")
    wait = _budget(ctx, 600.0)
    tag = [{"Key": "sim2real", "Value": CHECK}]

    base_id = ctx.unique_name("sim2real-ugbase-")
    ec.create_user(
        UserId=base_id, UserName="default", Engine="redis",
        AccessString="off -@all", NoPasswordRequired=True, Tags=tag,
    )
    ctx.on_cleanup(_drop(lambda: _delete_user(ec, base_id, wait), "UserNotFound"))

    app_id = ctx.unique_name("sim2real-ugapp-")
    ec.create_user(
        UserId=app_id, UserName=app_id, Engine="redis",
        AccessString="on ~app:* +@read", Passwords=[secrets.token_urlsafe(24)], Tags=tag,
    )
    ctx.on_cleanup(_drop(lambda: _delete_user(ec, app_id, wait), "UserNotFound"))

    for uid in (base_id, app_id):
        _until(lambda u=uid: _user(ec, u), lambda u: u is not None and u["Status"] == "active",
               f"user {uid} active", wait)

    group_id = ctx.unique_name("sim2real-ug-")
    created = ec.create_user_group(UserGroupId=group_id, Engine="redis", UserIds=[base_id, app_id], Tags=tag)
    ctx.on_cleanup(_drop(lambda: _delete_group(ec, group_id, wait), "UserGroupNotFound"))
    arn_shape = rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:{ctx.account}:usergroup:{re.escape(group_id)}"
    assert re.fullmatch(arn_shape, created.get("ARN", "")), (
        f"create returned ARN {created.get('ARN')!r}, expected the shape {arn_shape!r}"
    )

    group = _until(lambda: _group(ec, group_id), lambda g: g is not None and g["Status"] == "active",
                   f"user group {group_id} active", wait)
    assert group["UserGroupId"] == group_id, f"UserGroupId read back as {group['UserGroupId']!r}"
    assert group["Engine"] == "redis", f"Engine read back as {group['Engine']!r}, created as 'redis'"
    assert sorted(group["UserIds"]) == sorted([base_id, app_id]), (
        f"UserIds read back as {len(group['UserIds'])} id(s) {sorted(group['UserIds'])!r}, created with "
        f"the two users the check made"
    )
    assert group["ARN"] == created["ARN"], "the ARN DescribeUserGroups returns differs from the create's"
    assert group.get("ReplicationGroups", []) == [], f"no cache uses the group, yet it lists {group['ReplicationGroups']!r}"
    assert group.get("ServerlessCaches", []) == [], f"no cache uses the group, yet it lists {group['ServerlessCaches']!r}"

    for uid in (base_id, app_id):
        _until(lambda u=uid: _user(ec, u), lambda u: u is not None and group_id in u.get("UserGroupIds", []),
               f"user {uid} naming the group in its UserGroupIds", wait)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
