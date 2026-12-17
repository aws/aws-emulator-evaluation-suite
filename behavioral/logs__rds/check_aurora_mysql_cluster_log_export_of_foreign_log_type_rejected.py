"""aurora-mysql-cluster-log-export-of-foreign-log-type-rejected."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-mysql-cluster-log-export-of-foreign-log-type-rejected"
GROUP = "log-export"
SERVICES = ["logs", "rds"]

_ENGINE = "aurora-mysql"
_FOREIGN = "postgresql"
_TAG = {"Key": "sim2real", "Value": "aurora-mysql-log-type-refusal"}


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


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(ctx, probe, done, what: str, budget_s: float, interval_s: float = 2.0):
    """Poll ``probe()`` until ``done(value)``; raise naming the last value when the budget ends."""
    left = ctx.time_left()
    if left is not None:
        budget_s = max(5.0, min(budget_s, left - 30.0))
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last saw {value!r}")
        time.sleep(interval_s)


def _cluster(rds, cl_id: str):
    """The cluster's description, or None when RDS reports it not found."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _delete_cluster(ctx, rds, cl_id: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _wait(ctx, lambda: _cluster(rds, cl_id), lambda c: c is None,
          f"cluster {cl_id} deleted", 900, 5)


def _subnet_group(ctx, ec2, rds) -> str:
    """A private VPC with a subnet in each of two available zones, as a DB subnet group."""
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"fewer than two available zones: {zones!r}"
    vpc_id = ec2.create_vpc(
        CidrBlock="10.72.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnets = []
    for n, zone in enumerate(zones[:2]):
        sub = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.72.{n}.0/24", AvailabilityZone=zone,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}])["Subnet"]["SubnetId"]
        ctx.on_cleanup(_teardown(lambda s=sub: ec2.delete_subnet(SubnetId=s),
                                 "InvalidSubnetID.NotFound"))
        subnets.append(sub)
    name = ctx.unique_name("sim2real-xsvc-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real log type refusal",
        SubnetIds=subnets, Tags=[_TAG])
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
                             "DBSubnetGroupNotFoundFault"))
    return name


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An Aurora MySQL cluster refuses to export a log type only PostgreSQL publishes, at create and
    at modify, and keeps exactly the log types it was given; a MySQL log type is accepted.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/AuroraMySQL.Integrating.CloudWatch.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    logs = ctx.client("logs")

    version = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)[
        "DBEngineVersions"][0]["EngineVersion"]
    msg_head = f"You cannot use the log types '{_FOREIGN}' with engine version "
    msg_tail = ". For supported log types, see the documentation."

    def refused(got: tuple) -> bool:
        """The foreign-log-type refusal; the engine version it names in between is not graded."""
        code, msg = got
        return (code == "InvalidParameterCombination" and msg.startswith(msg_head)
                and msg.endswith(msg_tail))

    group = _subnet_group(ctx, ec2, rds)
    alphabet = string.ascii_letters + string.digits
    password = "".join(secrets.choice(alphabet) for _ in range(24))

    def create(cl_id: str, log_types: list):
        return rds.create_db_cluster(
            DBClusterIdentifier=cl_id, Engine=_ENGINE, EngineVersion=version,
            MasterUsername="simadmin", MasterUserPassword=password, DBSubnetGroupName=group,
            EnableCloudwatchLogsExports=log_types, BackupRetentionPeriod=1,
            DeletionProtection=False, Tags=[_TAG])

    refused_id = ctx.unique_name("sim2real-xsvc-amref-")
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, refused_id))
    got = _refusal(lambda: create(refused_id, ["error", _FOREIGN]))
    assert refused(got), (
        f"CreateDBCluster exporting {_FOREIGN!r} on {_ENGINE} answered {got!r}")
    assert _cluster(rds, refused_id) is None, f"the refused cluster {refused_id} exists anyway"
    orphan = logs.describe_log_groups(
        logGroupNamePrefix=f"/aws/rds/cluster/{refused_id}/")["logGroups"]
    assert orphan == [], f"log groups exist for the refused cluster: {orphan!r}"

    # The legal neighbour: the same request with only MySQL log types.
    ok_id = ctx.unique_name("sim2real-xsvc-amok-")
    created = create(ok_id, ["error"])["DBCluster"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, rds, ok_id))
    assert created.get("EnabledCloudwatchLogsExports") == ["error"], (
        f"CreateDBCluster echoed exports {created.get('EnabledCloudwatchLogsExports')!r}")
    _wait(ctx, lambda: (_cluster(rds, ok_id) or {}).get("Status"), lambda s: s == "available",
          f"cluster {ok_id} available", 900, 5)

    got = _refusal(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=ok_id, ApplyImmediately=True,
        CloudwatchLogsExportConfiguration={"EnableLogTypes": [_FOREIGN]}))
    assert refused(got), (
        f"ModifyDBCluster enabling {_FOREIGN!r} on {_ENGINE} answered {got!r}")
    after = _cluster(rds, ok_id)
    assert after.get("EnabledCloudwatchLogsExports") == ["error"], (
        f"the refused modify changed exports to {after.get('EnabledCloudwatchLogsExports')!r}")

    rds.modify_db_cluster(
        DBClusterIdentifier=ok_id, ApplyImmediately=True,
        CloudwatchLogsExportConfiguration={"EnableLogTypes": ["slowquery"]})
    _wait(ctx, lambda: sorted(_cluster(rds, ok_id).get("EnabledCloudwatchLogsExports") or []),
          lambda v: v == ["error", "slowquery"], f"cluster {ok_id} exporting error and slowquery",
          600, 5)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
