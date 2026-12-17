"""oracle-unlisted-national-character-set-rejected-utf8-accepted."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-unlisted-national-character-set-rejected-utf8-accepted"
GROUP = "character-sets"
SERVICES = ["rds"]

_ENGINE = "oracle-se2"
_LICENSE = "license-included"
_ACCEPTED = "UTF8"
_UNLISTED = "AL32UTF8"  # a database character set, not one of the two national sets
_USER = "ncharadm"
_DBNAME = "NCHS"
_TAGS = [{"Key": "sim2real", "Value": "oracle-unlisted-national-character-set-rejected-utf8-accepted"}]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call()`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _until(read, holds, *, about, within):
    """Repeat ``read()`` until ``holds`` is true; after ``within`` seconds raise with the last."""
    deadline = time.monotonic() + within
    while True:
        seen = read()
        if holds(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{about}: not true after {within:.0f}s; last {seen!r}")
        time.sleep(2)


def _window(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(30.0, min(cap_s, left - 60.0))


def _delete(call, missing, *, within=900.0):
    """A delete retried with backoff while its target is busy; ``missing`` codes mean already
    gone and anything else raises."""
    deadline = time.monotonic() + within
    delay = 2.0
    for _ in range(10):
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in missing:
                return
            if code not in ("InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
                            "DependencyViolation") or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 120.0)
    raise AssertionError("the delete was refused on all 10 attempts")


def _lookup(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _tear_down(rds, ident):
    _delete(lambda: rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                           DeleteAutomatedBackups=True), ("DBInstanceNotFound",))
    _until(lambda: _lookup(rds, ident), lambda i: i is None, about=f"{ident} deleted",
           within=1500)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDBInstance refuses an Oracle national character set other than AL16UTF16 or UTF8 and
    creates nothing; the same request with UTF8 succeeds and the instance reports it as its NCHAR set.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.OracleCharacterSets.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {_ENGINE} version in {ctx.region}"
    version = versions[0]["EngineVersion"]
    size = next((c for c in ("db.t3.small", "db.t3.medium", "db.m5.large")
                 if rds.describe_orderable_db_instance_options(
                     Engine=_ENGINE, EngineVersion=version, DBInstanceClass=c,
                     LicenseModel=_LICENSE, MaxRecords=20)["OrderableDBInstanceOptions"]), None)
    assert size, f"no small class is orderable for {_ENGINE} {version} {_LICENSE}"

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-nchar-"), VpcId=net.vpc_id,
        Description="sim2real oracle no ingress",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}])["GroupId"]
    ctx.on_cleanup(lambda: _delete(lambda: ec2.delete_security_group(GroupId=sg),
                                   ("InvalidGroup.NotFound",)))
    subnets = ctx.unique_name("sim2real-nchar-net-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                   ("DBSubnetGroupNotFoundFault",)))

    ident = ctx.unique_name("sim2real-nchar-")
    password = "As" + "".join(secrets.choice(string.ascii_letters + string.digits)
                              for _ in range(24))
    request = dict(
        DBInstanceIdentifier=ident, Engine=_ENGINE, EngineVersion=version, DBInstanceClass=size,
        LicenseModel=_LICENSE, AllocatedStorage=20, StorageType="gp3", MasterUsername=_USER,
        MasterUserPassword=password, DBName=_DBNAME, DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[sg], PubliclyAccessible=False, BackupRetentionPeriod=0,
        MultiAZ=False, DeletionProtection=False, Tags=_TAGS)

    # The teardown is registered first so an instance a wrong acceptance creates is deleted.
    ctx.on_cleanup(lambda: _tear_down(rds, ident))
    code, message = _refusal(lambda: rds.create_db_instance(NcharCharacterSetName=_UNLISTED, **request))
    major = version.split(".")[0]
    expected = (f"You tried to modify the NCHAR character set to {_UNLISTED}, which isn't supported "
                f"when creating an instance using version {major} of {_ENGINE}.")
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"an unlisted national character set must be refused with its code and message; got {(code, message)!r}")
    assert _lookup(rds, ident) is None, f"the refused request must create no instance {ident}"

    rds.create_db_instance(NcharCharacterSetName=_ACCEPTED, **request)
    inst = _until(lambda: _lookup(rds, ident),
                  lambda i: i is not None and i["DBInstanceStatus"] == "available",
                  about=f"{ident} available", within=_window(ctx, 1500))
    sets = (inst.get("CharacterSetName"), inst.get("NcharCharacterSetName"))
    assert sets == ("AL32UTF8", _ACCEPTED), (
        f"the instance must keep the default AL32UTF8 database set and report national set "
        f"{_ACCEPTED!r}; got {sets!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
