"""oracle-unsupported-character-set-rejected-el8mswin1253-accepted."""

from __future__ import annotations

import secrets
import time

import oracledb
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-unsupported-character-set-rejected-el8mswin1253-accepted"
GROUP = "character-sets"
SERVICES = ["rds"]

_CHARSET = "EL8MSWIN1253"
_UNSUPPORTED = "EL8PC737"  # an Oracle Greek character set outside the RDS for Oracle list
_SERVICE_NAME = "GREEKDB"
_OWNER = "greekowner"
_TAG_LIST = [
    {"Key": "sim2real", "Value": "oracle-unsupported-charset"},
    {"Key": "sim2real:managed", "Value": "true"},
]
_CANDIDATE_CLASSES = ("db.t3.small", "db.t3.medium", "db.m5.large")
_GREEK = "Αθήνα"


def _wait_for(read, ready, *, budget_s, what):
    """Read until ``ready(value)``; raise naming the last value once ``budget_s`` is spent."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _budget(ctx, wanted_s):
    """``wanted_s``, cut to what the run has left minus a margin for teardown."""
    left = ctx.time_left()
    if left is None:
        return wanted_s
    return max(30.0, min(wanted_s, left - 120.0))


def _describe(rds, ident):
    """The DB instance ``ident``, or None once RDS no longer knows it."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(rds, ident):
    """Delete ``ident`` without a snapshot and wait until RDS reports it gone."""
    for attempt in range(8):
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or attempt == 7:
                raise
            time.sleep(min(60, 5 * 2 ** attempt))
    _wait_for(lambda: _describe(rds, ident), lambda i: i is None, budget_s=1500,
              what=f"deletion of DB instance {ident}")


def _retry_delete(undo, absent_code, busy_code):
    """A cleanup retrying ``undo`` with backoff while a deleted instance still holds the target."""

    def run_it():
        for attempt in range(8):
            try:
                undo()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == absent_code:
                    return
                if code != busy_code or attempt == 7:
                    raise
                time.sleep(min(60, 5 * 2 ** attempt))

    return run_it


def _orderable_class(rds, version):
    """The first candidate class RDS offers for license-included oracle-se2 ``version``."""
    for klass in _CANDIDATE_CLASSES:
        options = rds.describe_orderable_db_instance_options(
            Engine="oracle-se2", EngineVersion=version, DBInstanceClass=klass,
            LicenseModel="license-included")["OrderableDBInstanceOptions"]
        if options:
            return klass
    raise AssertionError(f"none of {_CANDIDATE_CLASSES} is orderable for oracle-se2 {version}")


def _connect(host, port, password, budget_s):
    """A thin-mode oracledb connection, retried while a fresh endpoint still refuses it."""
    stop = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            return oracledb.connect(user=_OWNER, password=password, host=host, port=port,
                                    service_name=_SERVICE_NAME, tcp_connect_timeout=20)
        except oracledb.OperationalError as exc:
            if attempt == 9 or time.monotonic() > stop:
                raise AssertionError(f"no SQL connection to the instance endpoint: {exc}") from exc
            time.sleep(min(30, 2 * 2 ** attempt))
    raise AssertionError("unreachable")


def _create(rds, ident, version, klass, charset, password, subnets, sg):
    return rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="oracle-se2", EngineVersion=version,
        LicenseModel="license-included", DBInstanceClass=klass, AllocatedStorage=20,
        StorageType="gp3", MasterUsername=_OWNER, MasterUserPassword=password,
        DBName=_SERVICE_NAME, CharacterSetName=charset, DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[sg], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAG_LIST)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """CreateDBInstance refuses an Oracle character set outside the RDS list (EL8PC737) and creates
    nothing, while the listed EL8MSWIN1253 creates a database storing Greek as code page 1253 bytes.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Appendix.OracleCharacterSets.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()

    default = rds.describe_db_engine_versions(Engine="oracle-se2", DefaultOnly=True)["DBEngineVersions"]
    assert default, "RDS names no default oracle-se2 engine version in this region"
    version = default[0]["EngineVersion"]
    klass = _orderable_class(rds, version)

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-oragr-sg-"), Description="sim2real oracle charset",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG_LIST}])["GroupId"]
    ctx.on_cleanup(_retry_delete(lambda: ec2.delete_security_group(GroupId=sg),
                                 "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(1521)])

    subnets = ctx.unique_name("sim2real-oragr-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real oracle",
                               SubnetIds=list(net.private_subnets.values()), Tags=_TAG_LIST)
    ctx.on_cleanup(_retry_delete(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                 "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))

    ident = ctx.unique_name("sim2real-oragr-db-")
    password = "G" + secrets.token_hex(14)
    _create(rds, ident, version, klass, _CHARSET, password, subnets, sg)
    ctx.on_cleanup(lambda: _drop_instance(rds, ident))
    inst = _wait_for(lambda: _describe(rds, ident),
                     lambda i: i is not None and i["DBInstanceStatus"] == "available",
                     budget_s=_budget(ctx, 2400), what=f"DB instance {ident} available")
    assert inst.get("CharacterSetName") == _CHARSET, (
        f"DescribeDBInstances reports CharacterSetName {inst.get('CharacterSetName')!r}, "
        f"expected {_CHARSET!r}")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    table = ctx.unique_name("GRTEXT_").upper()
    conn = _connect(host, port, password, _budget(ctx, 300))
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT value FROM nls_database_parameters WHERE parameter = 'NLS_CHARACTERSET'")
            engine_charset = cur.fetchone()[0]
            assert engine_charset == _CHARSET, (
                f"the database runs NLS_CHARACTERSET {engine_charset!r}, expected {_CHARSET!r}")
            cur.execute(f"CREATE TABLE {table} (id NUMBER PRIMARY KEY, txt VARCHAR2(20))")
            cur.execute(f"INSERT INTO {table} (id, txt) VALUES (1, :1)", [_GREEK])
            conn.commit()
            cur.execute(f"SELECT txt, LENGTH(txt), LENGTHB(txt), DUMP(txt, 16) FROM {table}")
            rows = cur.fetchall()
    finally:
        conn.close()
    cp1253 = _GREEK.encode("cp1253")
    dump = f"Typ=1 Len={len(cp1253)}: " + ",".join(f"{b:x}" for b in cp1253)
    expected = [(_GREEK, len(_GREEK), len(cp1253), dump)]
    assert rows == expected, (
        f"Greek text under {_CHARSET} must be stored one byte per letter; got {rows!r}, "
        f"expected {expected!r}")

    refused_ident = ctx.unique_name("sim2real-oragr-no-")
    try:
        accepted = _create(rds, refused_ident, version, klass, _UNSUPPORTED, password, subnets, sg)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda: _drop_instance(rds, refused_ident))
        raise AssertionError(
            f"CreateDBInstance accepted {_UNSUPPORTED}: {accepted['DBInstance']['DBInstanceStatus']!r}")
    major = version.split(".")[0]
    want = ("InvalidParameterValue",
            f"You tried to modify the character set to {_UNSUPPORTED}, which isn't supported "
            f"when creating an instance using version {major} of oracle-se2.")
    assert got == want, f"CreateDBInstance with {_UNSUPPORTED} must be refused as {want!r}; got {got!r}"
    absent = _describe(rds, refused_ident)
    assert absent is None, f"the refused request still created a DB instance: {absent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
