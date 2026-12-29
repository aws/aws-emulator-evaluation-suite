"""delete-user-group-in-use-by-replication-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-group-in-use-by-replication-group-rejected"
GROUP = "user-group-state"
SERVICES = ["elasticache"]

NODE_TYPE = "cache.t4g.micro"
SETTLE_S = 1500.0


def _bounded(ctx, want: float) -> float:
    """``want`` seconds, cut to what the runner has left minus a margin for teardown."""
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 90.0))


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an accepted call raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call was accepted: {answer!r}")


def _ug(ec, ug_id: str) -> dict | None:
    try:
        return ec.describe_user_groups(UserGroupId=ug_id)["UserGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "UserGroupNotFound":
            return None
        raise


def _ug_settled(ctx, ec, ug_id: str, members: list) -> dict:
    """Poll until the user group reads active and lists exactly ``members`` as its replication groups."""
    deadline = time.monotonic() + _bounded(ctx, 900.0)
    pause = 2.0
    while True:
        ug = _ug(ec, ug_id)
        if ug is not None and ug["Status"] == "active" and ug.get("ReplicationGroups", []) == members:
            return ug
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {ug_id} reads {ug!r}, waited for active listing {members!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _ug_gone(ctx, ec, ug_id: str) -> None:
    """Poll until the user group no longer exists."""
    deadline = time.monotonic() + _bounded(ctx, 600.0)
    pause = 2.0
    while True:
        ug = _ug(ec, ug_id)
        if ug is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {ug_id} still reads {ug['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _discard_ug(ctx, ec, ug_id: str) -> None:
    """Delete the user group once it settles, then wait until it is gone."""
    deadline = time.monotonic() + _bounded(ctx, 600.0)
    pause = 2.0
    while True:
        ug = _ug(ec, ug_id)
        if ug is None:
            return
        if ug["Status"] in ("active", "create-failed"):
            try:
                ec.delete_user_group(UserGroupId=ug_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "UserGroupNotFound":
                    raise
            _ug_gone(ctx, ec, ug_id)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"user group {ug_id} still reads {ug['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _discard_user(ec, user_id: str) -> None:
    try:
        ec.delete_user(UserId=user_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "UserNotFound":
            raise


def _rg(ec, rg_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _rg_until(ctx, ec, rg_id: str, wanted: str | None) -> dict | None:
    """Poll the replication group until it reads ``wanted`` (None means gone)."""
    deadline = time.monotonic() + _bounded(ctx, SETTLE_S)
    pause = 2.0
    while True:
        seen = _rg(ec, rg_id)
        status = None if seen is None else seen["Status"]
        if status == wanted:
            return seen
        if status == "create-failed" or time.monotonic() > deadline:
            raise AssertionError(f"replication group {rg_id} reads {status!r}, waited for {wanted!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _discard_rg(ctx, ec, rg_id: str) -> None:
    """Delete the replication group once it can be deleted, then wait until it is gone."""
    deadline = time.monotonic() + _bounded(ctx, SETTLE_S)
    pause = 2.0
    requested = False
    while True:
        seen = _rg(ec, rg_id)
        if seen is None:
            return
        if not requested and seen["Status"] in ("available", "create-failed"):
            try:
                ec.delete_replication_group(ReplicationGroupId=rg_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                    raise
            requested = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group {rg_id} still reads {seen['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _discard_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteUserGroup on an active user group that an available replication group uses is
    refused and the group stays, still listing the replication group; once the replication
    group is deleted the identical request deletes the user group.
    """
    ec = ctx.client("elasticache")
    net = ctx.network()
    label = [{"Key": "sim2real", "Value": CHECK}]

    subnets = ctx.unique_name("sim2real-ecugd-sn-").lower()
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnets,
        CacheSubnetGroupDescription="sim2real user group in use subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=label,
    )
    ctx.on_cleanup(lambda n=subnets: _discard_subnet_group(ec, n))

    # Every user group needs a member whose user name is "default"; this one is switched off.
    user_id = ctx.unique_name("sim2real-ecugd-u-").lower()
    ec.create_user(
        UserId=user_id,
        UserName="default",
        Engine="redis",
        AccessString="off -@all",
        NoPasswordRequired=True,
        Tags=label,
    )
    ctx.on_cleanup(lambda u=user_id: _discard_user(ec, u))

    ug_id = ctx.unique_name("sim2real-ecugd-g-").lower()
    ec.create_user_group(UserGroupId=ug_id, Engine="redis", UserIds=[user_id], Tags=label)
    ctx.on_cleanup(lambda g=ug_id: _discard_ug(ctx, ec, g))
    _ug_settled(ctx, ec, ug_id, [])

    rg_id = ctx.unique_name("sim2real-ecugd-rg-").lower()
    # Registered after the user group's, so the replication group is deleted before the group it uses.
    ctx.on_cleanup(lambda r=rg_id: _discard_rg(ctx, ec, r))
    created = ec.create_replication_group(
        ReplicationGroupId=rg_id,
        ReplicationGroupDescription="sim2real replication group behind a user group",
        Engine="redis",
        CacheNodeType=NODE_TYPE,
        NumCacheClusters=1,
        TransitEncryptionEnabled=True,
        CacheSubnetGroupName=subnets,
        SecurityGroupIds=[net.security_group_id],
        UserGroupIds=[ug_id],
        Tags=label,
    )["ReplicationGroup"]
    assert created["ReplicationGroupId"] == rg_id, (
        f"create echoed id {created.get('ReplicationGroupId')!r}, expected the one sent"
    )
    group = _rg_until(ctx, ec, rg_id, "available")
    assert group.get("UserGroupIds") == [ug_id], (
        f"the replication group reads UserGroupIds {group.get('UserGroupIds')!r}"
    )
    _ug_settled(ctx, ec, ug_id, [rg_id])

    got = _refused(lambda: ec.delete_user_group(UserGroupId=ug_id))
    expected = (
        f"User group {ug_id} can't be deleted because it is still associated with at least 1 "
        "replication group or serverless cache."
    )
    assert got == ("InvalidUserGroupState", expected), (
        f"DeleteUserGroup on a user group in use answered {got!r}"
    )

    kept = _ug(ec, ug_id)
    assert kept is not None and kept["Status"] == "active", f"after the refusal the user group reads {kept!r}"
    assert kept.get("ReplicationGroups", []) == [rg_id], (
        f"after the refusal the user group lists {kept.get('ReplicationGroups')!r}"
    )

    ec.delete_replication_group(ReplicationGroupId=rg_id)
    _rg_until(ctx, ec, rg_id, None)
    _ug_settled(ctx, ec, ug_id, [])

    answer = ec.delete_user_group(UserGroupId=ug_id)
    assert answer["UserGroupId"] == ug_id, f"DeleteUserGroup echoed {answer.get('UserGroupId')!r}"
    _ug_gone(ctx, ec, ug_id)
    absent = _refused(lambda: ec.describe_user_groups(UserGroupId=ug_id))
    assert absent == ("UserGroupNotFound", f"User group {ug_id} not found."), (
        f"after the delete the user group read back as {absent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
