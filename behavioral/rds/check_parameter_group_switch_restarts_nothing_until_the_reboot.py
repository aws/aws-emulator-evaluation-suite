"""parameter-group-switch-restarts-nothing-until-the-reboot."""

from __future__ import annotations

import secrets
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "parameter-group-switch-restarts-nothing-until-the-reboot"
GROUP = "parameter_groups"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "parameter-group-switch"}]
_RESTARTED = "DB instance restarted"


def _describe(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _poll_end(ctx, cap_s):
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    return time.monotonic() + max(30.0, min(cap_s, left - 240.0))


def _until(ctx, read, accept, what, cap_s=1500.0):
    """Poll ``read()`` until ``accept`` holds, backing off from 2 s; raise on timeout."""
    end = _poll_end(ctx, cap_s)
    pause = 2.0
    while True:
        got = read()
        if got is not None and accept(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"never reached {what}; last read {got!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _events(rds, ident):
    """Every event RDS lists for the instance over the last hour, oldest first."""
    out, marker = [], None
    while True:
        page = rds.describe_events(
            SourceIdentifier=ident, SourceType="db-instance", Duration=60,
            **({"Marker": marker} if marker else {}),
        )
        out.extend(page["Events"])
        marker = page.get("Marker")
        if not marker:
            return sorted(out, key=lambda e: e["Date"])


def _restarts(events, since, until=None):
    """Restart events dated at or after ``since`` and, given ``until``, before it."""
    return [
        e for e in events
        if e["Message"] == _RESTARTED and e["Date"] >= since
        and (until is None or e["Date"] < until)
    ]


def _gone(read, what):
    end = time.monotonic() + 1500
    pause = 2.0
    while read() is not None:
        if time.monotonic() > end:
            raise RuntimeError(f"{what} still present after its delete")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_instance(rds, ident):
    """Delete the instance without a snapshot, then wait until DescribeDBInstances misses it."""
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState":
                raise
            desc = _describe(rds, ident)
            if desc is not None and desc["DBInstanceStatus"] == "deleting":
                break
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    _gone(lambda: _describe(rds, ident), f"instance {ident}")


def _delete_retrying(call, busy, gone):
    """Run a delete that a still-attached user refuses; back off while it is busy."""
    pause = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 120.0)
    call()


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving an instance onto another DB parameter group restarts nothing: the group reads
    pending-reboot and no restart event is listed until RebootDBInstance, which then lists one.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_ModifyDBInstance.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    default = rds.describe_db_engine_versions(
        Engine="postgres", DefaultOnly=True
    )["DBEngineVersions"]
    assert default, "no default postgres engine version in this region"
    version, family = default[0]["EngineVersion"], default[0]["DBParameterGroupFamily"]

    # The instance's own group, with no ingress: nothing connects to it.
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pgswitch-sg-"),
        Description="sim2real parameter group switch",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=sg: _delete_retrying(
        lambda: ec2.delete_security_group(GroupId=g), ("DependencyViolation",),
        ("InvalidGroup.NotFound",),
    ))

    subnets = ctx.unique_name("sim2real-pgswitch-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real parameter group switch",
        SubnetIds=net.subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=subnets: _delete_retrying(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",),
    ))

    group = ctx.unique_name("sim2real-pgswitch-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=group, DBParameterGroupFamily=family,
        Description="sim2real parameter group switch", Tags=_TAGS,
    )
    ctx.on_cleanup(lambda n=group: _delete_retrying(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=n),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",),
    ))
    rds.modify_db_parameter_group(
        DBParameterGroupName=group,
        Parameters=[{"ParameterName": "work_mem", "ParameterValue": "6144",
                     "ApplyMethod": "immediate"}],
    )

    ident = ctx.unique_name("sim2real-pgswitch-db-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="postgres", EngineVersion=version,
        DBInstanceClass="db.t3.micro", AllocatedStorage=20, MasterUsername="pgowner",
        MasterUserPassword="Pw" + secrets.token_hex(16), BackupRetentionPeriod=0,
        PubliclyAccessible=False, VpcSecurityGroupIds=[sg], DBSubnetGroupName=subnets,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda i=ident: _drop_instance(rds, i))
    first = _until(ctx, lambda: _describe(rds, ident),
                   lambda d: d["DBInstanceStatus"] == "available", "available")
    initial = [g["DBParameterGroupName"] for g in first["DBParameterGroups"]]
    assert initial == [f"default.{family}"], f"a new instance uses the family default: {initial!r}"
    assert _events(rds, ident), "RDS listed no event for the instance it just created"

    switch_at = datetime.now(timezone.utc)
    rds.modify_db_instance(DBInstanceIdentifier=ident, DBParameterGroupName=group,
                           ApplyImmediately=True)
    pending = _until(
        ctx, lambda: _describe(rds, ident),
        lambda d: d["DBInstanceStatus"] == "available"
        and [(g["DBParameterGroupName"], g["ParameterApplyStatus"])
             for g in d["DBParameterGroups"]] == [(group, "pending-reboot")],
        "the new group pending reboot", cap_s=900.0,
    )
    assert pending["DBInstanceStatus"] == "available", pending["DBInstanceStatus"]

    reboot_at = datetime.now(timezone.utc)
    rds.reboot_db_instance(DBInstanceIdentifier=ident)
    _until(
        ctx, lambda: _describe(rds, ident),
        lambda d: d["DBInstanceStatus"] == "available"
        and [(g["DBParameterGroupName"], g["ParameterApplyStatus"])
             for g in d["DBParameterGroups"]] == [(group, "in-sync")],
        "available with the new group in sync",
    )
    # The reboot's own restart event is the control: once it is listed, a restart caused by the
    # switch, which happened earlier, would be listed too.
    final = _until(ctx, lambda: _events(rds, ident),
                   lambda evs: bool(_restarts(evs, reboot_at)),
                   "a restart event after RebootDBInstance", cap_s=600.0)
    by_switch = _restarts(final, switch_at, reboot_at)
    assert by_switch == [], (
        "switching the parameter group restarted the instance: "
        f"{[(str(e['Date']), e['Message']) for e in by_switch]!r}"
    )
    by_reboot = _restarts(final, reboot_at)
    assert len(by_reboot) == 1, (
        "one RebootDBInstance should list one restart: "
        f"{[(str(e['Date']), e['Message']) for e in by_reboot]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
