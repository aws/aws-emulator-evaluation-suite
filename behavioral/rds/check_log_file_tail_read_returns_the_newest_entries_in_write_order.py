"""log-file-tail-read-returns-the-newest-entries-in-write-order."""

from __future__ import annotations

import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-tail-read-returns-the-newest-entries-in-write-order"
GROUP = "logging"
SERVICES = ["rds"]

_LABEL = [{"Key": "sim2real", "Value": "log-tail-order"}]
_CANDIDATE_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
_DB_USER = "sim2real"
_FILLER = 40
_TAIL = 12


def _remaining(ctx, cap_s, margin_s=10.0):
    """cap_s, or less when the runner has less time left (the margin keeps our own message)."""
    left = ctx.time_left()
    if left is None:
        return cap_s
    return max(1.0, min(cap_s, left - margin_s))


def _describe(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(ctx, rds, ident):
    """Delete the instance without a snapshot and return only once RDS no longer knows it."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    stop = time.monotonic() + _remaining(ctx, 1500, margin_s=5.0)
    while True:
        found = _describe(rds, ident)
        if found is None:
            return
        if time.monotonic() > stop:
            raise RuntimeError(
                f"instance {ident} still {found.get('DBInstanceStatus')!r} after its delete"
            )
        time.sleep(2)


def _drop_after_release(delete, busy, gone):
    """Run delete(); while a deleted instance still holds the resource (busy), back off and retry."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == gone:
                return
            if code != busy or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _instance_class(rds, version):
    for klass in _CANDIDATE_CLASSES:
        options = rds.describe_orderable_db_instance_options(
            Engine="postgres", EngineVersion=version, DBInstanceClass=klass
        ).get("OrderableDBInstanceOptions", [])
        if options:
            return klass
    raise AssertionError(f"no class of {_CANDIDATE_CLASSES!r} is orderable for postgres {version}")


def _provision(ctx, rds, ec2, db_password):
    """A private postgres instance the in-VPC runner may reach on 5432, once it is available."""
    version = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    klass = _instance_class(rds, version)

    net = ctx.network()
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-logtail-sg-"),
        Description="sim2real log tail order",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _LABEL}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _drop_after_release(
        lambda: ec2.delete_security_group(GroupId=sg), "DependencyViolation",
        "InvalidGroup.NotFound",
    ))
    assert re.fullmatch(r"sg-[0-9a-f]+", sg), f"CreateSecurityGroup returned GroupId {sg!r}"
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(5432)])

    subnets = ctx.unique_name("sim2real-logtail-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real log tail order",
        SubnetIds=net.private_subnet_ids,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_after_release(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
        "InvalidDBSubnetGroupStateFault", "DBSubnetGroupNotFoundFault",
    ))

    ident = ctx.unique_name("sim2real-logtail-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_DB_USER,
        MasterUserPassword=db_password,
        DBName="logtail",
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        VpcSecurityGroupIds=[sg],
        DBSubnetGroupName=subnets,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, ident))

    stop = time.monotonic() + _remaining(ctx, 1200)
    while True:
        found = _describe(rds, ident) or {}
        if found.get("DBInstanceStatus") == "available":
            return ident, found["Endpoint"]
        assert time.monotonic() < stop, (
            f"instance {ident} did not become available: {found.get('DBInstanceStatus')!r}"
        )
        time.sleep(2)


def _connect(ctx, endpoint, db_password):
    """A SQL session on the instance; a just-available endpoint can refuse briefly, so back off."""
    import psycopg

    host, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    pause = 2.0
    for attempt in range(10):
        try:
            conn = psycopg.connect(
                host=host, port=port, user=_DB_USER, password=db_password, dbname="logtail",
                sslmode="require", connect_timeout=20,
            )
            conn.autocommit = True
            return conn
        except psycopg.OperationalError as exc:
            if attempt == 9:
                raise AssertionError(f"no SQL session on {host}:{port}: {exc!r}") from exc
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _newest_log(rds, ident):
    """The log file RDS reports as written last."""
    files = []
    for page in rds.get_paginator("describe_db_log_files").paginate(DBInstanceIdentifier=ident):
        files += page.get("DescribeDBLogFiles", [])
    assert files, f"RDS lists no log file for instance {ident}"
    return max(files, key=lambda f: f.get("LastWritten") or 0)["LogFileName"]


def _read_from_start(rds, ident, name):
    """The whole file, following each Marker from "0" until nothing more is pending."""
    marker, text = "0", ""
    for _ in range(50):
        resp = rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, Marker=marker
        )
        text += resp.get("LogFileData") or ""
        if not resp.get("AdditionalDataPending"):
            return text
        marker = resp["Marker"]
    raise AssertionError(f"reading {name!r} from its start did not end within 50 portions")


def _position(lines, needle, where):
    hits = [i for i, line in enumerate(lines) if needle in line]
    assert len(hits) == 1, f"{needle!r} appears on {len(hits)} line(s) of {where}, expected one"
    return hits[0]


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """Entries the engine has just written come back in write order, and a read with NumberOfLines
    and no Marker returns exactly that many lines from the end of the file, not its start.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    db_password = "Lt" + secrets.token_urlsafe(20)
    ident, endpoint = _provision(ctx, rds, ec2, db_password)

    tag = uuid.uuid4().hex
    oldest = f"fill-{tag}-001"
    first = f"first-{tag}"
    second = f"second-{tag}"
    conn = _connect(ctx, endpoint, db_password)
    try:
        # WARNING reaches the server log under the default log_min_messages.
        conn.execute(
            "DO $$ BEGIN FOR i IN 1.." + str(_FILLER) + " LOOP "
            "RAISE WARNING 'fill-" + tag + "-%', lpad(i::text, 3, '0'); END LOOP; END $$"
        )
        # Each marker is assembled by RAISE, so no logged statement text can hold it whole.
        conn.execute("DO $$ BEGIN RAISE WARNING 'first-%', '" + tag + "'; END $$")
        conn.execute("DO $$ BEGIN RAISE WARNING 'second-%', '" + tag + "'; END $$")
    finally:
        conn.close()

    # The engine flushes its log on its own schedule: poll until the last entry reaches the tail.
    stop = time.monotonic() + _remaining(ctx, 300)
    while True:
        name = _newest_log(rds, ident)
        tail = rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, NumberOfLines=_TAIL
        )
        tail_text = tail.get("LogFileData") or ""
        if second in tail_text:
            break
        assert time.monotonic() < stop, (
            f"{second!r} never reached the last {_TAIL} lines of {name!r}; they read {tail_text!r}"
        )
        time.sleep(2)

    whole = _read_from_start(rds, ident, name).splitlines()
    tail_lines = tail_text.splitlines()
    assert len(tail_lines) == _TAIL, (
        f"NumberOfLines={_TAIL} with no Marker returned {len(tail_lines)} line(s) of a "
        f"{len(whole)}-line file"
    )

    at_oldest = _position(whole, oldest, f"{name!r} read from its start")
    at_last_fill = _position(whole, f"fill-{tag}-{_FILLER:03d}", f"{name!r} read from its start")
    at_first = _position(whole, first, f"{name!r} read from its start")
    at_second = _position(whole, second, f"{name!r} read from its start")
    assert at_oldest < at_last_fill < at_first < at_second, (
        f"entries are not in write order in {name!r}: oldest filler at line {at_oldest}, last "
        f"filler at {at_last_fill}, first marker at {at_first}, second marker at {at_second}"
    )

    starts = [
        i for i in range(len(whole) - _TAIL + 1) if whole[i:i + _TAIL] == tail_lines
    ]
    assert len(starts) == 1, (
        f"the {_TAIL} tail lines occur {len(starts)} time(s) as a run in the file read from its "
        f"start; tail {tail_lines!r}"
    )
    assert starts[0] > at_oldest, (
        f"the tail read began at line {starts[0]}, not after the oldest filler at {at_oldest}: it "
        f"returned the start of the file rather than its end"
    )
    assert starts[0] <= at_second < starts[0] + _TAIL, (
        f"the tail read spans lines {starts[0]}..{starts[0] + _TAIL - 1} of the file, which do not "
        f"hold the newest entry at line {at_second}"
    )
    assert oldest not in tail_text, f"the tail read holds the oldest filler: {tail_text!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
