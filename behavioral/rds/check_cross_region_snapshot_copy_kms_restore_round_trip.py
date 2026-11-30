"""cross-region-snapshot-copy-kms-restore-round-trip."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "cross-region-snapshot-copy-kms-restore-round-trip"
GROUP = "snapshots"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_TABLE = "sim2real_dp_xregion"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "cross-region-snapshot-copy-kms-restore-round-trip"},
]
_PORT = 5432


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(20))


def _poll(fn, pred, *, timeout_s, interval_s=2):
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            raise AssertionError(f"timed out after {timeout_s}s; last={val!r}")
        time.sleep(interval_s)
        val = fn()
    return val


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _snapshot(rds, snap_id):
    try:
        return rds.describe_db_snapshots(DBSnapshotIdentifier=snap_id)["DBSnapshots"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBSnapshotNotFound":
            return None
        raise


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get("DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}")


def _open_sg(ctx, port):
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _delete_sg(ec2, sg_id, *, timeout_s=600):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _subnet_group(ctx, rds):
    name = ctx.unique_name("sim2real-net-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, name))
    return name


def _delete_subnet_group(rds, name, *, timeout_s=900):
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code not in ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState") or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _delete_instance(rds, inst_id):
    try:
        rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBInstanceNotFound":
            raise
        return
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800, interval_s=2)


def _delete_snapshot(rds, snap_id):
    try:
        rds.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBSnapshotNotFound":
            raise
        return
    _poll(lambda: _snapshot(rds, snap_id), lambda s: s is None, timeout_s=600, interval_s=2)


def _delete_key(kms, key_id):
    kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)


def _sql_connect(host, port, password):
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=password, dbname=_DB,
        connect_timeout=30, cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_connect_with_retry(host, port, password, *, budget_s=420):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, password)
        except RequiredToolMissing:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection at {host}:{port} within {budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _rows(conn, sql):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return [] if cur.description is None else list(cur.fetchall())
    finally:
        cur.close()


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """CopyDBSnapshot into another region with a KmsKeyId there encrypts the copy and leaves it
    independently describable; copying it again back across regions with a second key still
    carries the original rows into a restore, read over SQL."""
    # The destination is a fixed second region, never the run's own.
    other = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    rds_w = ctx.client("rds")
    rds_e = ctx.client("rds", region=other)
    kms_w = ctx.client("kms")
    kms_e = ctx.client("kms", region=other)

    key_e = kms_e.create_key(
        Description="sim2real behavioral cross-region snapshot copy key (destination region)",
        Tags=[{"TagKey": "sim2real:managed", "TagValue": "true"}, {"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: _delete_key(kms_e, key_e))
    key_e_arn = kms_e.describe_key(KeyId=key_e)["KeyMetadata"]["Arn"]

    key_w = kms_w.create_key(
        Description="sim2real behavioral cross-region snapshot copy key (run region)",
        Tags=[{"TagKey": "sim2real:managed", "TagValue": "true"}, {"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: _delete_key(kms_w, key_w))
    key_w_arn = kms_w.describe_key(KeyId=key_w)["KeyMetadata"]["Arn"]

    engine = "postgres"
    version = _default_engine_version(rds_w, engine)
    inst_class = _orderable_class(rds_w, engine, version)
    password = _password()

    sg_id = _open_sg(ctx, _PORT)
    subnet_group = _subnet_group(ctx, rds_w)

    src_id = ctx.unique_name("sim2real-behav-xrsrc-")
    rds_w.create_db_instance(
        DBInstanceIdentifier=src_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=inst_class,
        AllocatedStorage=20,
        StorageType="gp3",
        MasterUsername=_USER,
        MasterUserPassword=password,
        DBName=_DB,
        Port=_PORT,
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        DeletionProtection=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds_w, src_id))
    src = _poll(
        lambda: _instance(rds_w, src_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800, interval_s=2,
    )
    assert src.get("StorageEncrypted") is False, (
        f"the source instance must start unencrypted so the first copy's encryption is its own "
        f"doing, got StorageEncrypted={src.get('StorageEncrypted')!r}"
    )
    src_host, src_port = ctx.endpoint_host(src["Endpoint"]["Address"], int(src["Endpoint"]["Port"]))

    conn = _sql_connect_with_retry(src_host, src_port, password)
    try:
        _rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')")
        written = [tuple(r) for r in _rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert written == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            f"source database did not accept the rows it was given: {written!r}"
        )
    finally:
        conn.close()

    snap_id = ctx.unique_name("sim2real-behav-xrsnap-")
    rds_w.create_db_snapshot(DBSnapshotIdentifier=snap_id, DBInstanceIdentifier=src_id, Tags=_TAGS)
    ctx.on_cleanup(lambda: _delete_snapshot(rds_w, snap_id))
    snap = _poll(
        lambda: _snapshot(rds_w, snap_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=1200, interval_s=2,
    )
    assert snap["Encrypted"] is False, f"expected the source manual snapshot unencrypted, got {snap['Encrypted']!r}"

    # --- Copy 1: west -> east, encrypting the copy with a key that lives only in east.
    # A cross-region CopyDBSnapshot needs the source's full ARN: a bare identifier is looked up
    # in the DESTINATION region (east) and never found there.
    east_copy_id = ctx.unique_name("sim2real-behav-xrcopy-e-")
    rds_e.copy_db_snapshot(
        SourceDBSnapshotIdentifier=snap["DBSnapshotArn"],
        TargetDBSnapshotIdentifier=east_copy_id,
        KmsKeyId=key_e,
        SourceRegion=ctx.region,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_snapshot(rds_e, east_copy_id))
    east_copy = _poll(
        lambda: _snapshot(rds_e, east_copy_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=2400, interval_s=2,
    )
    assert east_copy["Encrypted"] is True, (
        f"a CopyDBSnapshot given KmsKeyId must produce an encrypted copy, got Encrypted="
        f"{east_copy['Encrypted']!r}"
    )
    assert east_copy["KmsKeyId"] == key_e_arn, (
        f"the east copy must be encrypted with the key it was given ({key_e_arn!r}), got "
        f"{east_copy['KmsKeyId']!r}"
    )
    assert f":rds:{other}:" in east_copy["DBSnapshotArn"], (
        f"the destination copy's ARN must carry the destination region {other!r}: {east_copy['DBSnapshotArn']!r}"
    )

    # The copy is independent of its source: deleting the west snapshot leaves it untouched.
    rds_w.delete_db_snapshot(DBSnapshotIdentifier=snap_id)
    _poll(lambda: _snapshot(rds_w, snap_id), lambda s: s is None, timeout_s=600, interval_s=2)
    still_there = _snapshot(rds_e, east_copy_id)
    assert still_there is not None and still_there["Status"] == "available", (
        f"the east copy must survive the source snapshot's deletion, got {still_there!r}"
    )

    # --- Copy 2: east -> west, re-encrypting with a SECOND key that lives only in west.
    west_copy_id = ctx.unique_name("sim2real-behav-xrcopy-w-")
    rds_w.copy_db_snapshot(
        SourceDBSnapshotIdentifier=east_copy["DBSnapshotArn"],
        TargetDBSnapshotIdentifier=west_copy_id,
        KmsKeyId=key_w,
        SourceRegion=other,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_snapshot(rds_w, west_copy_id))
    west_copy = _poll(
        lambda: _snapshot(rds_w, west_copy_id),
        lambda s: s is not None and s.get("Status") == "available",
        timeout_s=2400, interval_s=2,
    )
    assert west_copy["Encrypted"] is True, f"expected the round-trip copy encrypted, got {west_copy['Encrypted']!r}"
    assert west_copy["KmsKeyId"] == key_w_arn, (
        f"the round-trip copy must carry its OWN key ({key_w_arn!r}), not the east one "
        f"({key_e_arn!r}); got {west_copy['KmsKeyId']!r}"
    )
    assert f":rds:{ctx.region}:" in west_copy["DBSnapshotArn"], (
        f"the round-trip copy's ARN must carry {ctx.region!r}: {west_copy['DBSnapshotArn']!r}"
    )

    # The round-trip copy is independent of the east copy it was made from.
    rds_e.delete_db_snapshot(DBSnapshotIdentifier=east_copy_id)
    _poll(lambda: _snapshot(rds_e, east_copy_id), lambda s: s is None, timeout_s=600, interval_s=2)
    still_there = _snapshot(rds_w, west_copy_id)
    assert still_there is not None and still_there["Status"] == "available", (
        f"the round-trip copy must survive the east copy's deletion, got {still_there!r}"
    )

    # --- Restore the round-trip copy and read the original rows back over SQL.
    dst_id = ctx.unique_name("sim2real-behav-xrdst-")
    rds_w.restore_db_instance_from_db_snapshot(
        DBInstanceIdentifier=dst_id,
        DBSnapshotIdentifier=west_copy_id,
        DBInstanceClass=inst_class,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds_w, dst_id))
    dst = _poll(
        lambda: _instance(rds_w, dst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1800, interval_s=2,
    )
    assert dst["StorageEncrypted"] is True, f"the restore must inherit encryption, got {dst['StorageEncrypted']!r}"
    assert dst["KmsKeyId"] == key_w_arn, (
        f"the restore must inherit the round-trip copy's key ({key_w_arn!r}), got {dst['KmsKeyId']!r}"
    )
    assert (dst["Endpoint"]["Address"], dst["Endpoint"]["Port"]) != (src["Endpoint"]["Address"], src["Endpoint"]["Port"]), (
        "the restored instance must have its own endpoint, not the source's"
    )
    dst_host, dst_port = ctx.endpoint_host(dst["Endpoint"]["Address"], int(dst["Endpoint"]["Port"]))

    conn = _sql_connect_with_retry(dst_host, dst_port, password)
    try:
        rows = [tuple(r) for r in _rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")]
        assert rows == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
            "a restore from a snapshot that crossed regions twice, re-encrypted at each hop, "
            f"must still hold exactly the original rows; got {rows!r}"
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
