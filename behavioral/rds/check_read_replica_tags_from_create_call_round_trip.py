"""read-replica-tags-from-create-call-round-trip."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "read-replica-tags-from-create-call-round-trip"
GROUP = "tagging"
SERVICES = ["rds"]

_SETTLED = {"available", "failed", "stopped", "storage-full", "incompatible-parameters",
            "incompatible-restore", "incompatible-network", "inaccessible-encryption-credentials"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, floor_s: float, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 30))


def _status(rds, ident: str) -> str | None:
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]["DBInstanceStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _poll(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; backs off from 2 s to 30 s between reads."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _delete_instance(ctx, rds, ident: str) -> None:
    """Delete an instance once it leaves its pending states, then wait until it is gone."""
    status = _poll(lambda: _status(rds, ident),
                   lambda s: s is None or s in _SETTLED or s == "deleting",
                   _budget(ctx, 60, 1200), f"instance {ident} settled before delete")
    if status is None:
        return
    if status != "deleting":
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _poll(lambda: _status(rds, ident), lambda s: s is None,
          _budget(ctx, 60, 1200), f"instance {ident} deleted")


def _tag_map(rds, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags passed to CreateDBInstanceReadReplica land on the replica alone, not the source's tags;
    ListTagsForResource and DescribeDBInstances both return them, and later tag adds and removals show.
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    zones = [z for z in net.availability_zones if z in net.subnets][:2]
    assert len(zones) == 2, f"the network offers subnets in {zones!r}; two zones are needed"

    sg_name = ctx.unique_name("sim2real-behav-rr-sg-")
    sg_id = ec2.create_security_group(
        GroupName=sg_name, Description="replica tagging, no ingress", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))

    subnet_group = ctx.unique_name("sim2real-behav-rr-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="replica tagging",
        SubnetIds=[net.subnets[z] for z in zones], Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
                             "DBSubnetGroupNotFoundFault"))

    source = ctx.unique_name("sim2real-behav-rr-src-")
    source_arn = rds.create_db_instance(
        DBInstanceIdentifier=source, Engine="mysql", DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20, StorageType="gp3", MasterUsername="dbuser",
        MasterUserPassword=secrets.token_hex(16), DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=1, DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "source-only", "Value": "primary"}],
    )["DBInstance"]["DBInstanceArn"]
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, source))
    src_shape = rf"^arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:db:{re.escape(source)}$"
    assert re.match(src_shape, source_arn), f"source ARN {source_arn!r} does not match {src_shape!r}"
    _poll(lambda: _status(rds, source), lambda s: s == "available",
          _budget(ctx, 120, 1000), f"source instance {source} available")

    replica = ctx.unique_name("sim2real-behav-rr-rep-")
    created = rds.create_db_instance_read_replica(
        DBInstanceIdentifier=replica, SourceDBInstanceIdentifier=source,
        DBInstanceClass="db.t4g.micro", PubliclyAccessible=False, MultiAZ=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "tier", "Value": "read"},
              {"Key": "cost-center", "Value": "4711"}],
    )["DBInstance"]
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, replica))
    arn = created["DBInstanceArn"]
    arn_shape = rf"^arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:db:{re.escape(replica)}$"
    assert re.match(arn_shape, arn), f"replica ARN {arn!r} does not match {arn_shape!r}"

    expected = {"sim2real": CHECK, "tier": "read", "cost-center": "4711"}
    seen = _poll(lambda: _tag_map(rds, arn), lambda m: m == expected,
                 _budget(ctx, 60, 300), "replica tags equal to the create call's Tags")
    assert "source-only" not in seen, f"the source's own tag reached the replica: {seen!r}"

    rds.add_tags_to_resource(ResourceName=arn, Tags=[{"Key": "owner", "Value": "analytics"}])
    rds.remove_tags_from_resource(ResourceName=arn, TagKeys=["cost-center"])
    after = {"sim2real": CHECK, "tier": "read", "owner": "analytics"}
    _poll(lambda: _tag_map(rds, arn), lambda m: m == after,
          _budget(ctx, 60, 300), "replica tags after one add and one removal")

    described = _poll(lambda: rds.describe_db_instances(DBInstanceIdentifier=replica)["DBInstances"][0],
                      lambda d: d["DBInstanceStatus"] == "available",
                      _budget(ctx, 120, 1200), f"replica {replica} available")
    assert described.get("ReadReplicaSourceDBInstanceIdentifier") == source, (
        f"replica names source {described.get('ReadReplicaSourceDBInstanceIdentifier')!r}, "
        f"expected {source!r}"
    )
    listed = {t["Key"]: t["Value"] for t in described.get("TagList", [])}
    assert listed == after, f"DescribeDBInstances TagList is {listed!r}, expected {after!r}"
    source_tags = _tag_map(rds, source_arn)
    assert source_tags == {"sim2real": CHECK, "source-only": "primary"}, (
        f"the source's tags changed to {source_tags!r} after the replica was tagged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
