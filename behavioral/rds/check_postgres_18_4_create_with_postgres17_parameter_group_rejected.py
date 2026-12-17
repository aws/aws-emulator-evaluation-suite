"""postgres-18-4-create-with-postgres17-parameter-group-rejected."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "postgres-18-4-create-with-postgres17-parameter-group-rejected"
GROUP = "engine-versions"
SERVICES = ["rds"]

_RELEASE = "18.4"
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


def _remove_instance(ctx, rds, ident):
    """Delete the instance without a final snapshot and wait until RDS reports it gone."""
    _retry_delete(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident,
                                                 SkipFinalSnapshot=True,
                                                 DeleteAutomatedBackups=True),
                  ("DBInstanceNotFound",), ("InvalidDBInstanceState",))
    _wait_for(ctx, lambda: _instance_or_none(rds, ident), lambda d: d is None,
              f"deletion of {ident}")


def _db_password() -> str:
    letters = string.ascii_letters + string.digits
    return "Vt7" + "".join(secrets.choice(letters) for _ in range(25))


def _own_parameter_group(ctx, rds, family):
    name = ctx.unique_name(f"sim2real-{family}-")
    rds.create_db_parameter_group(DBParameterGroupName=name, DBParameterGroupFamily=family,
                                  Description="sim2real family probe", Tags=_TAG)
    ctx.on_cleanup(lambda n=name: _retry_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=n),
        ("DBParameterGroupNotFound",), ("InvalidDBParameterGroupState",)))
    return name


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance for postgres 18.4 naming a postgres17 parameter group is refused and creates
    nothing; the identical request naming a postgres18 group is accepted and applies that group.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithParamGroups.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    older = _own_parameter_group(ctx, rds, "postgres17")
    matching = _own_parameter_group(ctx, rds, "postgres18")

    net = ctx.network(private=True)
    # A group with no inbound rule: nothing can reach the instance.
    group = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-pgfam-"), Description="sim2real closed group",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
    ctx.on_cleanup(lambda g=group: _retry_delete(lambda: ec2.delete_security_group(GroupId=g),
                                                 ("InvalidGroup.NotFound",),
                                                 ("DependencyViolation",)))
    subnet_group = ctx.unique_name("sim2real-pgfam-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnet_group,
                               DBSubnetGroupDescription="sim2real private tier",
                               SubnetIds=net.private_subnet_ids, Tags=_TAG)
    ctx.on_cleanup(lambda n=subnet_group: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=n),
        ("DBSubnetGroupNotFoundFault",), ("InvalidDBSubnetGroupStateFault",)))

    ident = ctx.unique_name("sim2real-pgfam-")
    # Registered before either create: the refused one must leave nothing, the control one is removed.
    ctx.on_cleanup(lambda i=ident: _remove_instance(ctx, rds, i))
    request = dict(
        DBInstanceIdentifier=ident, Engine="postgres", EngineVersion=_RELEASE,
        DBInstanceClass=_CLASS, AllocatedStorage=20, StorageType="gp2",
        MasterUsername=_DB_USER, MasterUserPassword=_db_password(),
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[group],
        PubliclyAccessible=False, MultiAZ=False, BackupRetentionPeriod=0,
        AutoMinorVersionUpgrade=False, DeletionProtection=False, Tags=_TAG)

    try:
        accepted = rds.create_db_instance(DBParameterGroupName=older, **request)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError(f"a postgres17 group on a {_RELEASE} instance was accepted: "
                             f"{accepted['DBInstance'].get('DBParameterGroups')!r}")
    code, message = refused
    assert code == "InvalidParameterCombination", (
        f"the family mismatch must be refused as InvalidParameterCombination; got {refused!r}")
    # The generated group name is masked: only the static text around it is graded.
    assert (message.startswith("The parameter group ") and older in message
            and message.endswith(" with DBParameterGroupFamily postgres17 can't be used for this "
                                 "instance. Use a parameter group with DBParameterGroupFamily "
                                 "postgres18.")), (
        f"the refusal must name the group and both families; got {message!r}")
    assert _instance_or_none(rds, ident) is None, "the refused create must not leave an instance"

    made = rds.create_db_instance(DBParameterGroupName=matching, **request)["DBInstance"]
    echoed = [g["DBParameterGroupName"] for g in made["DBParameterGroups"]]
    assert (made["DBInstanceIdentifier"], echoed) == (ident, [matching]), (
        f"the same request with the postgres18 group must be accepted under the same identifier; "
        f"got groups {echoed!r}")
    ready = _wait_for(ctx, lambda: _instance_or_none(rds, ident),
                      lambda d: d is not None and d["DBInstanceStatus"] == "available",
                      f"{ident} becoming available")
    applied = [(g["DBParameterGroupName"], g["ParameterApplyStatus"])
               for g in ready["DBParameterGroups"]]
    assert applied == [(matching, "in-sync")], (
        f"the available instance must run on its own postgres18 group, in sync; got {applied!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
