"""rds-max-allocated-storage-equal-to-the-allocation-is-kept-at-create-and-cleared-by-modify."""

from __future__ import annotations

import secrets
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-max-allocated-storage-equal-to-the-allocation-is-kept-at-create-and-cleared-by-modify"
GROUP = "server-side"
SERVICES = ["rds"]

_GIB = 20
#: Exactly 10% above the allocation: the smallest threshold that turns autoscaling on.
_THRESHOLD_GIB = 22
_ABSENT = "<absent>"
_LABEL = [{"Key": "sim2real", "Value": "storage-threshold-off"}]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance keeps a MaxAllocatedStorage equal to AllocatedStorage; a 10%-higher one set
    without ApplyImmediately applies at once, and ModifyDBInstance back to the allocation turns
    autoscaling off by clearing MaxAllocatedStorage from the instance.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIOPS.Autoscaling.html
    """
    rds = ctx.client("rds")
    group = _subnet_group(ctx, rds)
    db_id = ctx.unique_name("sim2real-rds-maxeq-")
    created = rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        DBInstanceClass="db.t3.micro",
        Engine="mysql",
        EngineVersion="8.0",
        MasterUsername="autoscaleadmin",
        MasterUserPassword="Eq" + secrets.token_hex(10),
        AllocatedStorage=_GIB,
        MaxAllocatedStorage=_GIB,
        StorageType="gp2",
        PubliclyAccessible=False,
        DBSubnetGroupName=group,
        BackupRetentionPeriod=0,
        Tags=_LABEL,
    )["DBInstance"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, db_id), holds_earlier=True)
    assert created["DBInstanceIdentifier"] == db_id, (
        f"CreateDBInstance answered for {created.get('DBInstanceIdentifier')!r}, not {db_id!r}"
    )

    at_create = _until_available(ctx, rds, db_id)
    assert at_create["AllocatedStorage"] == _GIB, (
        f"the instance reports AllocatedStorage {at_create['AllocatedStorage']!r}, expected {_GIB}"
    )
    assert at_create.get("MaxAllocatedStorage", _ABSENT) == _GIB, (
        f"created with MaxAllocatedStorage={_GIB}, the instance reports "
        f"{at_create.get('MaxAllocatedStorage', _ABSENT)!r}, expected {_GIB}"
    )

    # Autoscaling settings apply at once even when ApplyImmediately is false.
    raised = rds.modify_db_instance(
        DBInstanceIdentifier=db_id, MaxAllocatedStorage=_THRESHOLD_GIB, ApplyImmediately=False
    )["DBInstance"]
    assert raised.get("MaxAllocatedStorage") == _THRESHOLD_GIB, (
        f"ModifyDBInstance to {_THRESHOLD_GIB} without ApplyImmediately answered "
        f"MaxAllocatedStorage {raised.get('MaxAllocatedStorage', _ABSENT)!r}"
    )
    assert "MaxAllocatedStorage" not in raised.get("PendingModifiedValues", {}), (
        f"the threshold was deferred: PendingModifiedValues {raised['PendingModifiedValues']!r}"
    )
    on = _until_available(ctx, rds, db_id)
    assert on.get("MaxAllocatedStorage") == _THRESHOLD_GIB, (
        f"DescribeDBInstances reports MaxAllocatedStorage "
        f"{on.get('MaxAllocatedStorage', _ABSENT)!r} after the raise, expected {_THRESHOLD_GIB}"
    )
    assert on["AllocatedStorage"] == _GIB, (
        f"raising the threshold moved AllocatedStorage to {on['AllocatedStorage']!r}"
    )

    lowered = rds.modify_db_instance(
        DBInstanceIdentifier=db_id, MaxAllocatedStorage=_GIB, ApplyImmediately=False
    )["DBInstance"]
    assert "MaxAllocatedStorage" not in lowered, (
        f"ModifyDBInstance to the allocation without ApplyImmediately still answered "
        f"MaxAllocatedStorage {lowered['MaxAllocatedStorage']!r}; turning autoscaling off clears it"
    )
    off = _until_available(ctx, rds, db_id)
    assert "MaxAllocatedStorage" not in off, (
        f"DescribeDBInstances still reports MaxAllocatedStorage {off['MaxAllocatedStorage']!r} "
        f"after it was set equal to AllocatedStorage {_GIB}"
    )
    assert off["AllocatedStorage"] == _GIB, (
        f"turning autoscaling off moved AllocatedStorage to {off['AllocatedStorage']!r}"
    )
    assert "MaxAllocatedStorage" not in off.get("PendingModifiedValues", {}), (
        f"turning autoscaling off was deferred: PendingModifiedValues "
        f"{off['PendingModifiedValues']!r}"
    )

    # An instance outlives the cleanup bound, so it is deleted and awaited here.
    rds.delete_db_instance(
        DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    _wait_gone(ctx, rds, db_id)
    gone = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id))
    assert gone == ("DBInstanceNotFound", f"DBInstance {db_id} not found."), (
        f"DescribeDBInstances after the delete answered {gone!r}, expected DBInstanceNotFound"
    )


def _refusal(call) -> tuple[str, str]:
    """The error code and message ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where a refusal was expected: {answer!r}")


def _budget_s(ctx, cap_s: float) -> float:
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx) -> bool:
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _expired(ctx, message: str) -> None:
    """Raise for a lapsed wait: TimeoutError when the run budget ended it, else AssertionError."""
    if _budget_spent(ctx):
        raise TimeoutError(message)
    raise AssertionError(message)


def _until_available(ctx: Any, rds: Any, db_id: str, cap_s: float = 1500.0) -> dict:
    """Poll DescribeDBInstances with backoff until the instance is available, and return it."""
    budget_s = _budget_s(ctx, cap_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while True:
        found = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
        if found["DBInstanceStatus"] == "available":
            return found
        if time.monotonic() > stop:
            _expired(
                ctx,
                f"the instance stayed {found['DBInstanceStatus']!r} past "
                f"{budget_s:.0f}s instead of becoming available",
            )
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _state(rds: Any, db_id: str) -> str | None:
    """The instance's DBInstanceStatus, or None once DescribeDBInstances no longer finds it."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0][
            "DBInstanceStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _wait_gone(ctx: Any, rds: Any, db_id: str, cap_s: float = 1500.0) -> None:
    """Poll with backoff until DescribeDBInstances answers DBInstanceNotFound."""
    budget_s = _budget_s(ctx, cap_s)
    stop = time.monotonic() + budget_s
    pause = 2.0
    while (status := _state(rds, db_id)) is not None:
        if time.monotonic() > stop:
            _expired(ctx, f"the instance stayed {status!r} {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _drop_instance(ctx: Any, rds: Any, db_id: str) -> None:
    """Delete the instance unless it is gone or already deleting, then wait until it is gone."""
    status = _state(rds, db_id)
    if status is None:
        return
    if status != "deleting":
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _wait_gone(ctx, rds, db_id)


def _subnet_group(ctx: Any, rds: Any) -> str:
    """A DB subnet group of the run network, removed once no instance holds it."""
    name = ctx.unique_name("sim2real-rds-maxeq-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        SubnetIds=ctx.network().subnet_ids,
        DBSubnetGroupDescription="sim2real storage threshold off",
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, name))
    return name


def _drop_subnet_group(rds: Any, name: str) -> None:
    """Delete the subnet group, waiting with backoff while a deleting instance still holds it."""
    pause = 2.0
    for attempt in range(6):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 5:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
