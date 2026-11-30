"""log-file-portion-answers-an-unissued-marker-with-no-data."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-answers-an-unissued-marker-with-no-data"
GROUP = "logging"
SERVICES = ["rds"]

_LABEL = [{"Key": "sim2real", "Value": "log-portion-unissued-marker"}]
_SMALL_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
# The position RDS issues as a Marker: two decimal integers joined by a colon.
_MARKER_FORM = re.compile(r"[0-9]+:[0-9]+")


def _within(ctx, cap_s):
    """A wait's bound: cap_s, cut to what the runner leaves the check less a margin."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _lookup(rds, ident):
    """The instance description, or None once RDS no longer knows the identifier."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _remove_instance(ctx, rds, ident):
    """Delete the instance at once and wait until it is gone, so its subnet group can follow."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    limit = time.monotonic() + _within(ctx, 1500)
    while True:
        seen = _lookup(rds, ident)
        if seen is None:
            return
        if time.monotonic() > limit:
            raise RuntimeError(
                f"DB instance {ident} is still {seen.get('DBInstanceStatus')!r} after its delete"
            )
        time.sleep(2)


def _remove_subnet_group(rds, name):
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _small_class(rds, version):
    """The first small class this region offers for the postgres version."""
    for klass in _SMALL_CLASSES:
        offered = rds.describe_orderable_db_instance_options(
            Engine="postgres", EngineVersion=version, DBInstanceClass=klass
        ).get("OrderableDBInstanceOptions", [])
        if offered:
            return klass
    raise AssertionError(f"none of {_SMALL_CLASSES!r} is orderable for postgres {version}")


def _make_instance(ctx, rds):
    """A private postgres instance at the smallest size, available, with its teardown registered."""
    version = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    klass = _small_class(rds, version)
    group = ctx.unique_name("sim2real-logmark-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log portion unissued marker",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-logmark-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Pg" + secrets.token_urlsafe(20),
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        DBSubnetGroupName=group,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_instance(ctx, rds, ident))
    limit = time.monotonic() + _within(ctx, 1200)
    status = None
    while status != "available":
        status = (_lookup(rds, ident) or {}).get("DBInstanceStatus")
        if status == "available":
            break
        assert time.monotonic() < limit, f"DB instance {ident} never became available: {status!r}"
        time.sleep(2)
    return ident


def _fullest_log(rds, ident):
    """The name of the instance's largest log file, once RDS lists one with bytes."""
    deadline = time.monotonic() + 300
    while True:
        files = []
        for page in rds.get_paginator("describe_db_log_files").paginate(DBInstanceIdentifier=ident):
            files += page.get("DescribeDBLogFiles", [])
        sized = [f for f in files if (f.get("Size") or 0) > 0]
        if sized:
            return max(sized, key=lambda f: f["Size"])["LogFileName"]
        assert time.monotonic() < deadline, f"no log file of the instance holds bytes: {files!r}"
        time.sleep(2)


def _whole(rds, ident, name):
    """One read of the file from its start with no line limit."""
    resp = rds.download_db_log_file_portion(DBInstanceIdentifier=ident, LogFileName=name, Marker="0")
    assert resp.get("AdditionalDataPending") is False, (
        f"a small log read from its start reported more data pending: "
        f"{resp.get('AdditionalDataPending')!r}"
    )
    return resp.get("LogFileData") or ""


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Marker RDS never issued is answered with no log data, no Marker and nothing pending,
    while the markers it did issue keep resuming the file line by line.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _make_instance(ctx, rds)
    name = _fullest_log(rds, ident)
    lines = _whole(rds, ident, name).splitlines(keepends=True)
    assert len(lines) >= 2, f"log file {name!r} holds {len(lines)} line(s); the check needs two"

    first = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0", NumberOfLines=1
    )
    assert first.get("LogFileData") == lines[0], (
        f"one line from Marker '0' returned {first.get('LogFileData')!r}, not the file's first "
        f"line {lines[0]!r}"
    )
    issued = first.get("Marker")
    assert isinstance(issued, str) and _MARKER_FORM.fullmatch(issued), (
        f"the first page's Marker {issued!r} is not of the form <digits>:<digits>"
    )
    assert first.get("AdditionalDataPending") is True, (
        f"a {len(lines)}-line file read one line at a time reported AdditionalDataPending="
        f"{first.get('AdditionalDataPending')!r} after its first line"
    )

    unissued = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="sim2real-never-issued",
        NumberOfLines=1,
    )
    assert (unissued.get("LogFileData") or "") == "", (
        f"a Marker RDS never issued returned log data: {unissued.get('LogFileData')!r}"
    )
    assert unissued.get("Marker") is None, (
        f"a Marker RDS never issued was answered with a Marker: {unissued.get('Marker')!r}"
    )
    assert unissued.get("AdditionalDataPending") is False, (
        f"a Marker RDS never issued reported AdditionalDataPending="
        f"{unissued.get('AdditionalDataPending')!r}"
    )

    resumed = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker=issued, NumberOfLines=1
    )
    assert resumed.get("LogFileData") == lines[1], (
        f"the issued Marker resumed with {resumed.get('LogFileData')!r}, not the file's second "
        f"line {lines[1]!r}"
    )
    again = _whole(rds, ident, name)
    assert again.startswith("".join(lines)), (
        f"the file read whole after the unissued Marker no longer begins with its earlier "
        f"{len(lines)} lines; it now holds {len(again.splitlines())}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
