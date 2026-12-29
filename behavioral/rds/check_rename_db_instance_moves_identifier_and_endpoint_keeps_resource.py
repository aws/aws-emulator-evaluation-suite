"""rename-db-instance-moves-identifier-and-endpoint-keeps-resource."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rename-db-instance-moves-identifier-and-endpoint-keeps-resource"
GROUP = "instance-settings"
SERVICES = ["rds"]


def _refusal(fn) -> tuple:
    """(code, message) of the refusal ``fn()`` gets; a call that goes through fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {out!r}")


def _until(ctx, read, done, what: str, cap_s: float = 1200.0, margin_s: float = 360.0):
    """Poll ``read()`` until ``done(value)``; backs off from 2 s to 20 s, raises at the deadline."""
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - margin_s))
    deadline = time.monotonic() + cap
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {cap:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _instance(rds, instance_id: str):
    """The instance's description, or None once no instance carries that identifier."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(ctx, rds, names: tuple):
    """Delete the instance under whichever of its names it holds, then wait until both are free."""

    def undo() -> None:
        for name in names:
            try:
                rds.delete_db_instance(
                    DBInstanceIdentifier=name, SkipFinalSnapshot=True,
                    DeleteAutomatedBackups=True,
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                    raise
        for name in names:
            _until(ctx, lambda n=name: _instance(rds, n), lambda v: v is None,
                   f"instance {name} deleted", 900.0, 20.0)

    return undo


def _drop_group(rds, name: str):
    def undo() -> None:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
                raise

    return undo


@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ModifyDBInstance NewDBInstanceIdentifier moves the instance to the new name: the old name
    answers DBInstanceNotFound, the endpoint and ARN follow the new name, and the same resource
    (DbiResourceId, tags) carries on under it.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_RenameInstance.html
    """
    rds = ctx.client("rds")
    old_id = ctx.unique_name("sim2real-ren-a-").lower()
    new_id = ctx.unique_name("sim2real-ren-b-").lower()
    group = ctx.unique_name("sim2real-ren-sng-").lower()
    tag = {"Key": "sim2real", "Value": CHECK}

    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnet group for an instance rename",
        SubnetIds=ctx.network().subnet_ids[:2],
        Tags=[tag],
    )
    ctx.on_cleanup(_drop_group(rds, group))

    rds.create_db_instance(
        DBInstanceIdentifier=old_id,
        DBInstanceClass="db.t4g.micro",
        Engine="postgres",
        AllocatedStorage=20,
        StorageType="gp2",
        MasterUsername="appowner",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=group,
        PubliclyAccessible=False,
        MultiAZ=False,
        BackupRetentionPeriod=0,
        Tags=[tag],
    )
    ctx.on_cleanup(_drop_instance(ctx, rds, (new_id, old_id)), holds_earlier=True)

    before = _until(ctx, lambda: _instance(rds, old_id),
                    lambda v: v is not None and v["DBInstanceStatus"] == "available",
                    "instance available")
    resource_id = before.get("DbiResourceId", "")
    assert re.fullmatch(r"db-[A-Z0-9]{26}", resource_id), (
        f"the instance's resource id {resource_id!r} is not db- and 26 upper-case alphanumerics"
    )
    old_address = before["Endpoint"]["Address"]
    assert old_address.split(".")[0] == old_id, (
        f"the endpoint's first label is {old_address.split('.')[0]!r}, not the instance name"
    )

    rds.modify_db_instance(
        DBInstanceIdentifier=old_id, NewDBInstanceIdentifier=new_id, ApplyImmediately=True
    )
    after = _until(
        ctx, lambda: _instance(rds, new_id),
        lambda v: v is not None and v["DBInstanceStatus"] == "available"
        and v.get("Endpoint", {}).get("Address", "").split(".")[0] == new_id,
        "instance available under its new name",
    )

    assert after["DbiResourceId"] == resource_id, (
        f"the renamed instance has resource id {after['DbiResourceId']!r}, a different resource"
    )
    assert after["DBInstanceArn"] == f"arn:aws:rds:{ctx.region}:{ctx.account}:db:{new_id}", (
        f"the renamed instance's ARN does not name the new identifier: {after['DBInstanceArn']!r}"
    )
    new_address = after["Endpoint"]["Address"]
    assert new_address.split(".")[1:] == old_address.split(".")[1:], (
        f"only the first endpoint label should change; {new_address!r} vs {old_address!r}"
    )
    tags_now = rds.list_tags_for_resource(ResourceName=after["DBInstanceArn"])["TagList"]
    assert tag in tags_now, f"the rename dropped the instance's tag; tags now {tags_now!r}"

    old_gone = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=old_id))
    assert old_gone == ("DBInstanceNotFound", f"DBInstance {old_id} not found."), (
        f"the old name still answers after the rename: {old_gone!r}"
    )

    rds.delete_db_instance(
        DBInstanceIdentifier=new_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
    )
    _until(ctx, lambda: _instance(rds, new_id), lambda v: v is None,
           "renamed instance deleted", 900.0, 30.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
