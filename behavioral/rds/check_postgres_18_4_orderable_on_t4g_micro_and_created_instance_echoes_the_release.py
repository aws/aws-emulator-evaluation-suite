"""postgres-18-4-orderable-on-t4g-micro-and-created-instance-echoes-the-release."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "postgres-18-4-orderable-on-t4g-micro-and-created-instance-echoes-the-release"
GROUP = "engine-versions"
SERVICES = ["rds"]

_RELEASE = "18.4"
_FAMILY = "postgres18"
_CLASS = "db.t4g.micro"
_DB_USER = "appowner"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _until(ctx) -> float:
    """A monotonic instant leaving a margin under the runner's remaining time, at least 60 s out."""
    left = ctx.time_left()
    span = 1500.0 if left is None else max(60.0, min(1500.0, left - 60.0))
    return time.monotonic() + span


def _wait_for(ctx, read, done, label):
    """Poll ``read`` until ``done`` holds; reads first, then backs off from 2 s up to 20 s."""
    stop = _until(ctx)
    nap = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{label} never happened; last read {seen!r}")
        time.sleep(nap)
        nap = min(nap * 1.6, 20.0)


def _retry_delete(call, gone_codes, wait_codes):
    """Issue ``call``; a gone code ends it, a wait code is retried with backoff (10 tries max)."""
    nap = 2.0
    for attempt in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in wait_codes or attempt == 9:
                raise
        time.sleep(nap)
        nap = min(nap * 2, 60.0)


def _instance_or_none(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop(rds, ident):
    _retry_delete(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident,
                                                 SkipFinalSnapshot=True,
                                                 DeleteAutomatedBackups=True),
                  ("DBInstanceNotFound",), ("InvalidDBInstanceState",))


def _remove_instance(ctx, rds, ident):
    """Delete the instance without a final snapshot and wait until RDS reports it gone."""
    _drop(rds, ident)
    _wait_for(ctx, lambda: _instance_or_none(rds, ident), lambda d: d is None,
              f"deletion of {ident}")


def _db_password() -> str:
    letters = string.ascii_letters + string.digits
    return "Qm4" + "".join(secrets.choice(letters) for _ in range(25))


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


@tags("axis:happy-path", "cap:c1", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PostgreSQL 18.4 is one postgres18 catalog entry orderable on db.t4g.micro; an instance pinned
    to it is accepted, echoes 18.4, reaches available on default.postgres18, then deletes and
    reads as not found.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-versions.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")

    entries = rds.describe_db_engine_versions(Engine="postgres",
                                              EngineVersion=_RELEASE)["DBEngineVersions"]
    shape = [(e["Engine"], e["EngineVersion"], e["DBParameterGroupFamily"]) for e in entries]
    assert shape == [("postgres", _RELEASE, _FAMILY)], (
        f"postgres {_RELEASE} must be exactly one entry in family {_FAMILY}; got {shape!r}")
    family = entries[0]["DBParameterGroupFamily"]

    offers = rds.describe_orderable_db_instance_options(
        Engine="postgres", EngineVersion=_RELEASE, DBInstanceClass=_CLASS,
        Vpc=True)["OrderableDBInstanceOptions"]
    pairs = sorted({(o["EngineVersion"], o["DBInstanceClass"]) for o in offers})
    assert pairs == [(_RELEASE, _CLASS)], (
        f"{_CLASS} must be orderable for postgres {_RELEASE} and the filter must hold; got {pairs!r}")

    net = ctx.network(private=True)
    # A group with no inbound rule: nothing can reach the instance.
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pg184-"), Description="sim2real closed group",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
    ctx.on_cleanup(lambda g=group: _retry_delete(lambda: ec2.delete_security_group(GroupId=g),
                                                 ("InvalidGroup.NotFound",),
                                                 ("DependencyViolation",)))
    subnet_group = ctx.unique_name("sim2real-pg184-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnet_group,
                               DBSubnetGroupDescription="sim2real private tier",
                               SubnetIds=net.private_subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda n=subnet_group: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n),
        ("DBSubnetGroupNotFoundFault",), ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-pg184-")
    made = rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="postgres", EngineVersion=_RELEASE,
        DBInstanceClass=_CLASS, AllocatedStorage=20, StorageType="gp2",
        MasterUsername=_DB_USER, MasterUserPassword=_db_password(),
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[group],
        PubliclyAccessible=False, MultiAZ=False, BackupRetentionPeriod=0,
        AutoMinorVersionUpgrade=False, DeletionProtection=False, Tags=_TAG)["DBInstance"]
    ctx.on_cleanup(lambda i=ident: _remove_instance(ctx, rds, i))
    assert (made["DBInstanceIdentifier"], made["EngineVersion"], made["DBInstanceClass"]) == (
        ident, _RELEASE, _CLASS), (
        f"CreateDBInstance must echo {_RELEASE} on {_CLASS}; got "
        f"{(made['EngineVersion'], made['DBInstanceClass'])!r}")

    ready = _wait_for(ctx, lambda: _instance_or_none(rds, ident),
                      lambda d: d is not None and d["DBInstanceStatus"] == "available",
                      f"{ident} becoming available")
    assert (ready["Engine"], ready["EngineVersion"]) == ("postgres", _RELEASE), (
        f"the available instance must run postgres {_RELEASE}; reads "
        f"{(ready['Engine'], ready['EngineVersion'])!r}")
    groups = [g["DBParameterGroupName"] for g in ready["DBParameterGroups"]]
    assert groups == [f"default.{family}"], (
        f"with no group named the instance takes default.{family}; got {groups!r}")

    _drop(rds, ident)
    _wait_for(ctx, lambda: _instance_or_none(rds, ident), lambda d: d is None,
              f"deletion of {ident}")
    gone = _refusal(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident))
    code, message = gone
    # The generated identifier is masked: only the static text around it is graded.
    assert (code == "DBInstanceNotFound" and message.startswith("DBInstance ")
            and ident in message and message.endswith(" not found.")), (
        f"the deleted instance must read as not found, naming it; got {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
