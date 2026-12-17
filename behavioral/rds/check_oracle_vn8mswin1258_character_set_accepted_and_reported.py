"""oracle-vn8mswin1258-character-set-accepted-and-reported."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-vn8mswin1258-character-set-accepted-and-reported"
GROUP = "character-sets"
SERVICES = ["rds"]

_ENGINE = "oracle-se2"
_LICENSE = "license-included"
_CHARSET = "VN8MSWIN1258"
_USER = "csadmin"
_DBNAME = "VNCS"
_TAGS = [{"Key": "sim2real", "Value": "oracle-vn8mswin1258-character-set-accepted-and-reported"}]


def _poll(fetch, ok, *, label, seconds):
    """``fetch()`` until ``ok`` holds; past ``seconds`` raise quoting the last result."""
    end = time.monotonic() + seconds
    while True:
        got = fetch()
        if ok(got):
            return got
        if time.monotonic() > end:
            raise AssertionError(f"{label} not seen within {seconds:.0f}s; last {got!r}")
        time.sleep(2)


def _room(ctx, cap_s):
    """``cap_s`` bounded by the runner's remaining budget less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _undo(call, done_codes, *, seconds=900.0):
    """Delete with backoff while the resource is busy; its not-found code means gone; any other
    error raises."""
    end = time.monotonic() + seconds
    pause = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in done_codes:
                return
            if code not in ("InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
                            "DependencyViolation") or time.monotonic() > end:
                raise
        time.sleep(pause)
        pause = min(2 * pause, 120.0)
    raise AssertionError("the delete kept being refused for 10 attempts")


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _remove(rds, ident):
    _undo(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                         DeleteAutomatedBackups=True), ("DBInstanceNotFound",))
    _poll(lambda: _instance(rds, ident), lambda i: i is None,
          label=f"deletion of {ident}", seconds=1500)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance accepts the listed Oracle character set VN8MSWIN1258, which the engine
    version offers, and the available instance reports it beside the default national set.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.OracleCharacterSets.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    offered = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True,
                                              ListSupportedCharacterSets=True)["DBEngineVersions"]
    assert offered, f"no default {_ENGINE} version in {ctx.region}"
    version = offered[0]["EngineVersion"]
    listed = {c["CharacterSetName"] for c in offered[0].get("SupportedCharacterSets", [])}
    assert _CHARSET in listed, f"{_ENGINE} {version} must offer {_CHARSET}; offers {sorted(listed)!r}"
    size = next((c for c in ("db.t3.small", "db.t3.medium", "db.m5.large")
                 if rds.describe_orderable_db_instance_options(
                     Engine=_ENGINE, EngineVersion=version, DBInstanceClass=c,
                     LicenseModel=_LICENSE, MaxRecords=20)["OrderableDBInstanceOptions"]), None)
    assert size, f"no small class is orderable for {_ENGINE} {version} {_LICENSE}"

    # A group with no ingress rule: nothing can reach the listener.
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-oracs-"), VpcId=net.vpc_id,
        Description="sim2real oracle no ingress",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}])["GroupId"]
    ctx.on_cleanup(lambda: _undo(lambda: ec2.delete_security_group(GroupId=sg),
                                 ("InvalidGroup.NotFound",)))
    subnets = ctx.unique_name("sim2real-oracs-net-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _undo(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                 ("DBSubnetGroupNotFoundFault",)))

    ident = ctx.unique_name("sim2real-oracs-")
    password = "Vn" + "".join(secrets.choice(string.ascii_letters + string.digits)
                              for _ in range(24))
    rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine=_ENGINE, EngineVersion=version, DBInstanceClass=size,
        LicenseModel=_LICENSE, AllocatedStorage=20, StorageType="gp3", MasterUsername=_USER,
        MasterUserPassword=password, DBName=_DBNAME, CharacterSetName=_CHARSET,
        DBSubnetGroupName=subnets, VpcSecurityGroupIds=[sg], PubliclyAccessible=False,
        BackupRetentionPeriod=0, MultiAZ=False, DeletionProtection=False, Tags=_TAGS)
    ctx.on_cleanup(lambda: _remove(rds, ident))
    inst = _poll(lambda: _instance(rds, ident),
                 lambda i: i is not None and i["DBInstanceStatus"] == "available",
                 label=f"{ident} available", seconds=_room(ctx, 1500))
    sets = (inst.get("CharacterSetName"), inst.get("NcharCharacterSetName"))
    assert sets == (_CHARSET, "AL16UTF16"), (
        f"the instance must report character set {_CHARSET!r} and the default national set "
        f"'AL16UTF16'; got {sets!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
