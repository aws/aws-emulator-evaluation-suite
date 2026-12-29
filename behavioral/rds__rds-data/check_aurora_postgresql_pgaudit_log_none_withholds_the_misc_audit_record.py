"""aurora-postgresql-pgaudit-log-none-withholds-the-misc-audit-record."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-postgresql-pgaudit-log-none-withholds-the-misc-audit-record"
GROUP = "audit-logging"
SERVICES = ["rds", "rds-data"]

_ENGINE = "aurora-postgresql"
_DATABASE = "auditdb"
_LABEL = [{"Key": "sim2real", "Value": "pgaudit-log-classes"}]
# The Data API answers these while a new writer is still coming up or resuming.
_WARMING = ("DatabaseResumingException", "DatabaseUnavailableException")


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


def _left(ctx, cap: float) -> float:
    """A wait cap that never outlasts the runner's own budget."""
    left = ctx.time_left()
    return cap if left is None else max(5.0, min(cap, left - 60.0))


def _until(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming ``what`` and the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _found(describe, missing: str):
    """``describe()``, or None once it answers the resource's not-found code."""
    try:
        return describe()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == missing:
            return None
        raise


def _delete_and_wait(ctx, delete, describe, missing: str, what: str) -> None:
    _teardown(delete, missing)()
    _until(lambda: _found(describe, missing), lambda d: d is None,
           budget_s=_left(ctx, 1200.0), what=f"{what} deleted")


def _user_value(rds, group: str, name: str):
    pages = rds.get_paginator("describe_db_parameters").paginate(
        DBParameterGroupName=group, Source="user")
    for page in pages:
        for param in page["Parameters"]:
            if param["ParameterName"] == name:
                return param.get("ParameterValue")
    return None


def _set_audit_classes(rds, group: str, value: str) -> None:
    rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=[
        {"ParameterName": "pgaudit.log", "ParameterValue": value, "ApplyMethod": "immediate"}])
    stored = _user_value(rds, group, "pgaudit.log")
    assert stored == value, f"parameter group stores pgaudit.log={stored!r}, expected {value!r}"


def _sql(ctx, db: dict, sql: str) -> list:
    out = ctx.client("rds-data").execute_statement(
        resourceArn=db["arn"], secretArn=db["secret"], database=_DATABASE, sql=sql)
    return out.get("records", [])


def _audit_setting(ctx, db: dict):
    """The pgaudit.log a new statement sees, or the warm-up code the Data API answered instead."""
    try:
        rows = _sql(ctx, db, "SELECT current_setting('pgaudit.log')")
    except ClientError as exc:
        if exc.response["Error"]["Code"] in _WARMING:
            return exc.response["Error"]["Code"]
        raise
    return rows[0][0].get("stringValue") if rows else None


def _engine_log(rds, ident: str, since_ms: int) -> str:
    """Every engine log file written since ``since_ms``, read whole across its markers."""
    names = []
    for page in rds.get_paginator("describe_db_log_files").paginate(
            DBInstanceIdentifier=ident, FileLastWritten=since_ms):
        names += [f["LogFileName"] for f in page["DescribeDBLogFiles"]]
    text = []
    for name in sorted(names):
        marker = "0"
        for _ in range(50):
            part = rds.download_db_log_file_portion(
                DBInstanceIdentifier=ident, LogFileName=name, Marker=marker)
            text.append(part.get("LogFileData") or "")
            following = part.get("Marker")
            if not part.get("AdditionalDataPending") or not following or following == marker:
                break
            marker = following
    return "".join(text)


def _audited(log: str, token: str) -> bool:
    """Whether ``log`` holds the MISC session audit record of ``SET application_name`` to token."""
    record = f",MISC,SET,,,SET application_name = '{token}',<not logged>"
    return any("AUDIT: SESSION," in line and line.endswith(record) for line in log.splitlines())


@tags("axis:negative-delivery", "cap:c3", "cap:c4", "concern:data-plane",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """With pgaudit.log=misc a SET is written to the engine log as a MISC audit record and a table
    read is not; switching the parameter group to none withholds the record, and misc restores it.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Appendix.PostgreSQL.CommonDBATasks.pgaudit.reference.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert len(versions) == 1, f"expected one default {_ENGINE} version, got {len(versions)}"
    family = versions[0]["DBParameterGroupFamily"]

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-pgaudit-sg-"), VpcId=net.vpc_id,
        Description="sim2real aurora audit check, no inbound rules",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda s=sg: ec2.delete_security_group(GroupId=s),
                             "InvalidGroup.NotFound"))

    subnets = ctx.unique_name("sim2real-behav-pgaudit-net-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, SubnetIds=net.subnet_ids,
                               DBSubnetGroupDescription="sim2real aurora audit check", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda n=subnets: rds.delete_db_subnet_group(DBSubnetGroupName=n),
                             "DBSubnetGroupNotFoundFault"))

    group = ctx.unique_name("sim2real-behav-pgaudit-pg-")
    rds.create_db_parameter_group(DBParameterGroupName=group, DBParameterGroupFamily=family,
                                  Description="sim2real pgaudit statement classes", Tags=_LABEL)
    ctx.on_cleanup(_teardown(lambda g=group: rds.delete_db_parameter_group(DBParameterGroupName=g),
                             "DBParameterGroupNotFound"))
    rds.modify_db_parameter_group(DBParameterGroupName=group, Parameters=[
        {"ParameterName": "shared_preload_libraries", "ParameterValue": "pgaudit",
         "ApplyMethod": "pending-reboot"}])
    _set_audit_classes(rds, group, "misc")

    cluster_id = ctx.unique_name("sim2real-behav-pgaudit-db-")
    cluster_arn = rds.create_db_cluster(
        DBClusterIdentifier=cluster_id, Engine=_ENGINE, DatabaseName=_DATABASE,
        MasterUsername="auditadmin", ManageMasterUserPassword=True, EnableHttpEndpoint=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 1.0},
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], StorageEncrypted=True,
        DeletionProtection=False, BackupRetentionPeriod=1, Tags=_LABEL)["DBCluster"]["DBClusterArn"]
    assert re.fullmatch(rf"arn:[^:]+:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:"
                        rf"{re.escape(cluster_id)}", cluster_arn), f"cluster ARN {cluster_arn!r}"
    ctx.on_cleanup(lambda c=cluster_id: _delete_and_wait(
        ctx, lambda: rds.delete_db_cluster(DBClusterIdentifier=c, SkipFinalSnapshot=True),
        lambda: rds.describe_db_clusters(DBClusterIdentifier=c), "DBClusterNotFoundFault",
        f"cluster {c}"), holds_earlier=True)

    writer = f"{cluster_id}-w"
    rds.create_db_instance(
        DBInstanceIdentifier=writer, DBClusterIdentifier=cluster_id, Engine=_ENGINE,
        DBInstanceClass="db.serverless", DBParameterGroupName=group, PubliclyAccessible=False,
        Tags=_LABEL)
    ctx.on_cleanup(lambda w=writer: _delete_and_wait(
        ctx, lambda: rds.delete_db_instance(DBInstanceIdentifier=w),
        lambda: rds.describe_db_instances(DBInstanceIdentifier=w), "DBInstanceNotFound",
        f"writer {w}"), holds_earlier=True)

    inst = _until(lambda: rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0],
                  lambda d: d["DBInstanceStatus"] == "available"
                  and [g["ParameterApplyStatus"] for g in d["DBParameterGroups"]] == ["in-sync"],
                  budget_s=_left(ctx, 1500.0), what=f"writer {writer} available and in-sync")
    assert [g["DBParameterGroupName"] for g in inst["DBParameterGroups"]] == [group], (
        f"writer reports parameter groups {inst['DBParameterGroups']!r}")
    cluster = _until(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
                     lambda c: c["Status"] == "available" and "MasterUserSecret" in c,
                     budget_s=_left(ctx, 600.0), what=f"cluster {cluster_id} available")
    secret_arn = cluster["MasterUserSecret"]["SecretArn"]
    assert re.fullmatch(rf"arn:[^:]+:secretsmanager:{re.escape(ctx.region)}:{ctx.account}:secret:"
                        r"rds!cluster-[\w-]+-[A-Za-z0-9]{6}", secret_arn), (
        f"managed admin secret ARN {secret_arn!r}")
    db = {"arn": cluster_arn, "secret": secret_arn}
    started_ms = int(time.time() * 1000) - 120_000

    seen = _until(lambda: _audit_setting(ctx, db), lambda v: v == "misc",
                  budget_s=_left(ctx, 420.0), what="statements seeing pgaudit.log=misc")
    assert seen == "misc", f"pgaudit.log read {seen!r}"
    first, withheld, restored = (f"s2r{secrets.token_hex(6)}" for _ in range(3))
    table = f"read_{secrets.token_hex(6)}"
    _sql(ctx, db, "CREATE EXTENSION IF NOT EXISTS pgaudit")
    _sql(ctx, db, f"CREATE TABLE {table} (note text)")
    _sql(ctx, db, f"INSERT INTO {table} VALUES ('row')")
    rows = _sql(ctx, db, f"SELECT note FROM {table}")
    assert rows == [[{"stringValue": "row"}]], f"the table read returned {rows!r}"
    _sql(ctx, db, f"SET application_name = '{first}'")

    log = _until(lambda: _engine_log(rds, writer, started_ms), lambda t: _audited(t, first),
                 budget_s=_left(ctx, 300.0), what="the MISC audit record of the first SET")
    assert f"SELECT note FROM {table}" not in log, (
        "pgaudit.log=misc wrote the table read, a READ-class statement, to the engine log")

    def _apply_status():
        found = rds.describe_db_instances(DBInstanceIdentifier=writer)["DBInstances"][0]
        return [g["ParameterApplyStatus"] for g in found["DBParameterGroups"]]

    _set_audit_classes(rds, group, "none")
    _until(_apply_status, lambda s: s == ["in-sync"], budget_s=_left(ctx, 600.0),
           what="pgaudit.log=none applied to the writer")
    _until(lambda: _audit_setting(ctx, db), lambda v: v == "none",
           budget_s=_left(ctx, 600.0), what="statements seeing pgaudit.log=none")
    _sql(ctx, db, f"SET application_name = '{withheld}'")

    _set_audit_classes(rds, group, "misc")
    _until(_apply_status, lambda s: s == ["in-sync"], budget_s=_left(ctx, 600.0),
           what="pgaudit.log=misc applied to the writer again")
    _until(lambda: _audit_setting(ctx, db), lambda v: v == "misc",
           budget_s=_left(ctx, 600.0), what="statements seeing pgaudit.log=misc again")
    _sql(ctx, db, f"SET application_name = '{restored}'")

    # The engine writes its log in statement order, so the later record arriving bounds the earlier.
    log = _until(lambda: _engine_log(rds, writer, started_ms), lambda t: _audited(t, restored),
                 budget_s=_left(ctx, 300.0), what="the MISC audit record after restoring misc")
    leaked = [line for line in log.splitlines() if withheld in line]
    assert leaked == [], f"a SET run while pgaudit.log=none reached the engine log: {leaked!r}"
    assert _audited(log, first), "the first MISC audit record is no longer in the engine log"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
