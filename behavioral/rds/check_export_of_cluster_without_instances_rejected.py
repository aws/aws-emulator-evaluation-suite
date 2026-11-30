"""export-of-cluster-without-instances-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "export-of-cluster-without-instances-rejected"
GROUP = "export"
SERVICES = ["rds"]


def _wait_budget(ctx, reserve_s: float, default_s: float = 900.0) -> float:
    """The time left less ``reserve_s`` for the steps after a wait, but never under half the time left."""
    left = ctx.time_left()
    left = default_s if left is None else left
    return max(left - reserve_s, left / 2)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float, pause_s: float = 2.0):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause_s)
        pause_s = min(pause_s * 2, 15.0)


def _cluster_gone(rds, ident: str, budget_s: float) -> None:
    """Wait until DescribeDBClusters answers DBClusterNotFoundFault for ``ident``."""

    def read():
        try:
            return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return None
            raise

    _until(read, lambda s: s is None, f"deletion of {ident}", budget_s)


def _network(ctx, ec2, rds, label: str) -> str:
    """A private VPC with two subnets in two zones and a DB subnet group over them."""
    tag = [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]
    vpc = ec2.create_vpc(
        CidrBlock="10.62.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert len(zones) >= 2, f"a DB subnet group needs two zones; {ctx.region} offered {zones!r}"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sid = ec2.create_subnet(
            VpcId=vpc,
            CidrBlock=f"10.62.{i * 16}.0/20",
            AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _teardown(lambda s=sid: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")
        )
        subnets.append(sid)
    rds.create_db_subnet_group(
        DBSubnetGroupName=label,
        DBSubnetGroupDescription="sim2real export source state",
        SubnetIds=subnets,
        Tags=[{"Key": "sim2real", "Value": label}],
    )
    ctx.on_cleanup(
        _teardown(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=label),
            "DBSubnetGroupNotFoundFault",
        )
    )
    return label


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Exporting an available DB cluster that holds no DB instance is refused with
    InvalidExportSourceState, unlike a missing cluster, which is refused with DBClusterNotFoundFault.
    """
    ec2 = ctx.client("ec2")
    kms = ctx.client("kms")
    rds = ctx.client("rds")
    label = ctx.unique_name("sim2real-expsrc-")

    key = kms.create_key(
        Description=label, Tags=[{"TagKey": "sim2real", "TagValue": label}]
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _teardown(
            lambda: kms.schedule_key_deletion(KeyId=key, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    group = _network(ctx, ec2, rds, label)

    cluster = rds.create_db_cluster(
        DBClusterIdentifier=label,
        Engine="aurora-postgresql",
        MasterUsername="sim2real",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": label}],
    )["DBCluster"]
    cluster_arn = cluster["DBClusterArn"]

    def _delete_cluster() -> None:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=label, SkipFinalSnapshot=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
                raise
        _cluster_gone(rds, label, 900.0)

    ctx.on_cleanup(_delete_cluster)

    described = _until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=label)["DBClusters"][0],
        lambda c: c["Status"] == "available",
        f"cluster {label} available",
        min(1200.0, _wait_budget(ctx, 300.0)),
    )
    assert described["DBClusterMembers"] == [], (
        f"the cluster was created with no instance but lists members {described['DBClusterMembers']!r}"
    )

    def _export(task: str, source: str):
        return lambda: rds.start_export_task(
            ExportTaskIdentifier=task,
            SourceArn=source,
            S3BucketName=f"{label}-bucket",
            IamRoleArn=f"arn:aws:iam::{ctx.account}:role/{label}-role",
            KmsKeyId=key,
        )

    absent = f"{label}-absent"
    absent_arn = cluster_arn.rsplit(":", 1)[0] + f":{absent}"
    control = _refusal(_export(f"{label}-ctl", absent_arn))
    code, message = control
    assert (
        code == "DBClusterNotFoundFault"
        and message.startswith("DB cluster ")
        and message.endswith(" was not found.")
    ), f"exporting a cluster that does not exist answered {control!r}"

    got = _refusal(_export(f"{label}-task", cluster_arn))
    code, message = got
    assert (
        code == "InvalidExportSourceState"
        and message.startswith("The source cluster arn:")
        and message.endswith(" can't be exported because it doesn't have an instance.")
    ), f"exporting the instance-less cluster answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
