"""create-user-group-members-sharing-user-name-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-group-members-sharing-user-name-rejected"
GROUP = "users"
SERVICES = ["elasticache"]


def _gone_ok(undo, *absent_codes):
    """A cleanup that runs ``undo`` and raises on every error but the named not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as err:
            if err.response["Error"]["Code"] not in absent_codes:
                raise

    return _run


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, answering {out!r}")


def _poll(read, done, what, budget_s=600.0):
    """``read()`` until ``done(value)``; raises naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _user_status(ec, uid):
    return ec.describe_users(UserId=uid)["Users"][0]["Status"]


def _group_status(ec, gid):
    try:
        return ec.describe_user_groups(UserGroupId=gid)["UserGroups"][0]["Status"]
    except ClientError as err:
        if err.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise


def _drop_group(ec, gid):
    """Delete the group once it settles and wait until it is gone, so its users can be deleted."""
    _poll(lambda: _group_status(ec, gid), lambda s: s in (None, "active"), "group settled")
    _gone_ok(lambda: ec.delete_user_group(UserGroupId=gid), "UserGroupNotFound")()
    _poll(lambda: _group_status(ec, gid), lambda s: s is None, "group deleted")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateUserGroup naming two users that share one UserName is refused with DuplicateUserName
    and leaves no group, while the same group without the second of them is created.
    """
    ec = ctx.client("elasticache")
    shared = ctx.unique_name("sim2real-shared-")
    members = {}
    for role, user_name in (("default", "default"), ("first", shared), ("second", shared)):
        uid = ctx.unique_name(f"sim2real-ug{role[0]}-")
        ec.create_user(
            UserId=uid,
            UserName=user_name,
            Engine="redis",
            Passwords=[uuid.uuid4().hex],
            AccessString="on ~* +@all",
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_gone_ok(lambda u=uid: ec.delete_user(UserId=u), "UserNotFound"))
        members[role] = uid
    for uid in members.values():
        _poll(lambda u=uid: _user_status(ec, u), lambda s: s == "active", "user active")

    gid = ctx.unique_name("sim2real-ugrp-")
    ctx.on_cleanup(lambda: _drop_group(ec, gid))
    code, msg = _refusal(lambda: ec.create_user_group(
        UserGroupId=gid, Engine="redis", UserIds=list(members.values()),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    assert code == "DuplicateUserName", f"two members sharing a UserName answered code {code!r}"
    head = "User group can't contain users with the same user name. Found conflict for "
    assert msg.startswith(head) and msg.endswith(".") and shared in msg[len(head):], (
        f"DuplicateUserName message {msg!r} is not {head!r} + <shared user name> + '.'"
    )

    code, msg = _refusal(lambda: ec.describe_user_groups(UserGroupId=gid))
    assert code == "UserGroupNotFound", f"after the refusal, reading the group answered {code!r}"
    assert msg.startswith("User group ") and msg.endswith(" not found.") and gid in msg, (
        f"UserGroupNotFound message {msg!r} is not 'User group <id> not found.'"
    )

    kept = [members["default"], members["first"]]
    ec.create_user_group(UserGroupId=gid, Engine="redis", UserIds=kept,
                         Tags=[{"Key": "sim2real", "Value": CHECK}])
    group = _poll(lambda: ec.describe_user_groups(UserGroupId=gid)["UserGroups"][0],
                  lambda g: g["Status"] == "active", "group active")
    assert sorted(group["UserIds"]) == sorted(kept), (
        f"the control group holds {sorted(group['UserIds'])!r}, expected {sorted(kept)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
