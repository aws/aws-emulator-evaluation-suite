"""rds-create-db-instance-refuses-max-allocated-storage-below-the-allocation."""

from __future__ import annotations

import secrets
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-create-db-instance-refuses-max-allocated-storage-below-the-allocation"
GROUP = "server-side"
SERVICES = ["rds"]

_STORAGE = 20
_BELOW = 19
#: The legal neighbour above the allocation: exactly 10% more.
_TEN_PERCENT_UP = 22
_MARK = [{"Key": "sim2real", "Value": "storage-threshold-floor"}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance refuses a MaxAllocatedStorage below AllocatedStorage, leaving no
    instance; exactly 10% above it is accepted and reads back as the threshold.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_PIOPS.Autoscaling.html
    """
    rds = ctx.client("rds")
    sng = _own_subnet_group(ctx, rds)
    spec = {
        "DBInstanceClass": "db.t3.micro",
        "Engine": "mysql",
        "EngineVersion": "8.0",
        "MasterUsername": "floorcheck",
        "MasterUserPassword": "Fl" + secrets.token_hex(10),
        "AllocatedStorage": _STORAGE,
        "StorageType": "gp2",
        "PubliclyAccessible": False,
        "DBSubnetGroupName": sng,
        "BackupRetentionPeriod": 0,
        "Tags": _MARK,
    }

    refused_id = ctx.unique_name(f"sim2real-rds-floor{_BELOW}-")
    ctx.on_cleanup(lambda: _remove_instance(ctx, rds, refused_id), holds_earlier=True)
    message = "Max storage size must be greater than storage size"
    got = _refused(
        lambda: rds.create_db_instance(
            DBInstanceIdentifier=refused_id, MaxAllocatedStorage=_BELOW, **spec
        )
    )
    assert got == ("InvalidParameterCombination", message), (
        f"MaxAllocatedStorage={_BELOW} over AllocatedStorage={_STORAGE} was refused with "
        f"{got!r}, expected {('InvalidParameterCombination', message)!r}"
    )
    left = _refused(lambda: rds.describe_db_instances(DBInstanceIdentifier=refused_id))
    assert left == ("DBInstanceNotFound", f"DBInstance {refused_id} not found."), (
        f"after refusing MaxAllocatedStorage={_BELOW}, DescribeDBInstances answered "
        f"{left!r} instead of DBInstanceNotFound"
    )

    kept_id = ctx.unique_name("sim2real-rds-floor22-")
    rds.create_db_instance(
        DBInstanceIdentifier=kept_id, MaxAllocatedStorage=_TEN_PERCENT_UP, **spec
    )
    ctx.on_cleanup(lambda: _remove_instance(ctx, rds, kept_id), holds_earlier=True)
    ready = _ready(ctx, rds, kept_id)
    assert ready.get("MaxAllocatedStorage") == _TEN_PERCENT_UP, (
        f"an instance created with MaxAllocatedStorage={_TEN_PERCENT_UP} reports "
        f"{ready.get('MaxAllocatedStorage')!r}"
    )
    assert ready["AllocatedStorage"] == _STORAGE, (
        f"the accepted instance reports AllocatedStorage {ready['AllocatedStorage']!r}, "
        f"expected {_STORAGE}"
    )

    # The instance cannot finish deleting inside the cleanup bound, so it goes here.
    rds.delete_db_instance(
        DBInstanceIdentifier=kept_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    _wait_gone(ctx, rds, kept_id)


def _refused(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; raises AssertionError if it succeeds."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {outcome!r}")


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


def _status(rds: Any, db_id: str) -> str | None:
    """The instance's DBInstanceStatus, or None once DescribeDBInstances no longer finds it."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0][
            "DBInstanceStatus"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _ready(ctx: Any, rds: Any, db_id: str, cap_s: float = 1500.0) -> dict:
    """The instance once DescribeDBInstances reports it available, polling with backoff."""
    budget_s = _budget_s(ctx, cap_s)
    give_up = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
        if seen["DBInstanceStatus"] == "available":
            return seen
        if time.monotonic() > give_up:
            _expired(ctx, f"instance still {seen['DBInstanceStatus']!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _wait_gone(ctx: Any, rds: Any, db_id: str, cap_s: float = 1500.0) -> None:
    """Poll with backoff until DescribeDBInstances answers DBInstanceNotFound."""
    budget_s = _budget_s(ctx, cap_s)
    give_up = time.monotonic() + budget_s
    pause = 2.0
    while (status := _status(rds, db_id)) is not None:
        if time.monotonic() > give_up:
            _expired(ctx, f"instance still {status!r} {budget_s:.0f}s after its delete")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _remove_instance(ctx: Any, rds: Any, db_id: str) -> None:
    """Delete the instance if it exists and is not already deleting, then wait until it is gone."""
    status = _status(rds, db_id)
    if status is None:
        return
    if status != "deleting":
        rds.delete_db_instance(
            DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    _wait_gone(ctx, rds, db_id)


def _own_subnet_group(ctx: Any, rds: Any) -> str:
    """A subnet group over the run network, deleted after its instances are gone."""
    name = ctx.unique_name("sim2real-rds-floor-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real storage threshold floor",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_MARK,
    )
    ctx.on_cleanup(lambda: _release_subnet_group(rds, name))
    return name


def _release_subnet_group(rds: Any, name: str) -> None:
    """Delete the subnet group; while an instance still holds it, back off a bounded few times."""
    for wait_s in (2, 4, 8, 16, 16, 0):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or not wait_s:
                raise
        time.sleep(wait_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
