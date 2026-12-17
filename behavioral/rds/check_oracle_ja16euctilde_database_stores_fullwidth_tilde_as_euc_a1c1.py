"""oracle-ja16euctilde-database-stores-fullwidth-tilde-as-euc-a1c1."""

from __future__ import annotations

import secrets
import time

import oracledb
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-ja16euctilde-database-stores-fullwidth-tilde-as-euc-a1c1"
GROUP = "character-sets"
SERVICES = ["rds"]

_CHARSET = "JA16EUCTILDE"
_SERVICE_NAME = "KANADB"
_OWNER = "kanaowner"
_TAG_LIST = [
    {"Key": "sim2real", "Value": "oracle-ja16euctilde"},
    {"Key": "sim2real:managed", "Value": "true"},
]
_CANDIDATE_CLASSES = ("db.t3.small", "db.t3.medium", "db.m5.large")
_KANA = "カナ漢字"  # katakana KA, NA and the kanji pair for "kanji"
_FULLWIDTH_TILDE = "～"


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


def _dump_of(data: bytes) -> str:
    """What Oracle's DUMP(col, 16) prints for a VARCHAR2 holding ``data``."""
    return f"Typ=1 Len={len(data)}: " + ",".join(f"{b:x}" for b in data)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """An oracle-se2 instance created with CharacterSetName JA16EUCTILDE runs that database character
    set: kana and kanji are stored as two-byte EUC, and U+FF5E maps to EUC A1C1 and back.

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
        GroupName=ctx.unique_name("sim2real-orajp-sg-"), Description="sim2real oracle charset",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG_LIST}])["GroupId"]
    ctx.on_cleanup(_retry_delete(lambda: ec2.delete_security_group(GroupId=sg),
                                 "InvalidGroup.NotFound", "DependencyViolation"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(1521)])

    subnets = ctx.unique_name("sim2real-orajp-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real oracle",
                               SubnetIds=list(net.private_subnets.values()), Tags=_TAG_LIST)
    ctx.on_cleanup(_retry_delete(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                                 "DBSubnetGroupNotFoundFault", "InvalidDBSubnetGroupStateFault"))

    ident = ctx.unique_name("sim2real-orajp-db-")
    password = "K" + secrets.token_hex(14)
    rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="oracle-se2", EngineVersion=version,
        LicenseModel="license-included", DBInstanceClass=klass, AllocatedStorage=20,
        StorageType="gp3", MasterUsername=_OWNER, MasterUserPassword=password,
        DBName=_SERVICE_NAME, CharacterSetName=_CHARSET, DBSubnetGroupName=subnets,
        VpcSecurityGroupIds=[sg], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAG_LIST)
    ctx.on_cleanup(lambda: _drop_instance(rds, ident))

    inst = _wait_for(lambda: _describe(rds, ident),
                     lambda i: i is not None and i["DBInstanceStatus"] == "available",
                     budget_s=_budget(ctx, 2400), what=f"DB instance {ident} available")
    assert inst.get("CharacterSetName") == _CHARSET, (
        f"DescribeDBInstances reports CharacterSetName {inst.get('CharacterSetName')!r}, "
        f"expected {_CHARSET!r}")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    table = ctx.unique_name("JPTEXT_").upper()
    conn = _connect(host, port, password, _budget(ctx, 300))
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT value FROM nls_database_parameters WHERE parameter = 'NLS_CHARACTERSET'")
            engine_charset = cur.fetchone()[0]
            assert engine_charset == _CHARSET, (
                f"the database runs NLS_CHARACTERSET {engine_charset!r}, expected {_CHARSET!r}")
            cur.execute(f"CREATE TABLE {table} (id NUMBER PRIMARY KEY, txt VARCHAR2(40))")
            cur.executemany(f"INSERT INTO {table} (id, txt) VALUES (:1, :2)",
                            [(1, _KANA), (2, _FULLWIDTH_TILDE)])
            conn.commit()
            cur.execute(f"SELECT id, txt, LENGTH(txt), LENGTHB(txt), DUMP(txt, 16) FROM {table} "
                        "ORDER BY id")
            rows = cur.fetchall()
    finally:
        conn.close()

    expected = [
        (1, _KANA, 4, 8, _dump_of(_KANA.encode("euc_jp"))),
        (2, _FULLWIDTH_TILDE, 1, 2, _dump_of(b"\xa1\xc1")),
    ]
    assert rows == expected, (
        f"stored text under {_CHARSET} must round-trip as two-byte EUC; got {rows!r}, "
        f"expected {expected!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
