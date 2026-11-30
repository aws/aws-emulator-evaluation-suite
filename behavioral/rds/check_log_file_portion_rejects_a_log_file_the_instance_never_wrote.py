"""log-file-portion-rejects-a-log-file-the-instance-never-wrote."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-rejects-a-log-file-the-instance-never-wrote"
GROUP = "logging"
SERVICES = ["rds"]

_LABEL = [{"Key": "sim2real", "Value": "log-portion-missing-file"}]
_SMALL_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")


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
    group = ctx.unique_name("sim2real-logmiss-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log portion missing file",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-logmiss-")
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


def _listed(rds, ident, part):
    """Every log file name the instance lists whose name contains part, across all pages."""
    names = []
    for page in rds.get_paginator("describe_db_log_files").paginate(
        DBInstanceIdentifier=ident, FilenameContains=part
    ):
        names += [f["LogFileName"] for f in page.get("DescribeDBLogFiles", [])]
    return names


def _refusal(fn):
    """The (code, message) a refused call returns; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DownloadDBLogFilePortion refuses a log file name the instance never wrote with
    DBLogFileNotFoundFault, while a log file it lists downloads.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _make_instance(ctx, rds)
    name = _fullest_log(rds, ident)
    control = _whole(rds, ident, name)
    assert control, f"the listed log file {name!r} downloaded with no data"

    missing = f"error/sim2real-never-written-{secrets.token_hex(6)}.log"
    got = _refusal(lambda: rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=missing, Marker="0"
    ))
    assert got == ("DBLogFileNotFoundFault", f"DBLog File: {missing} is not found on the DB instance"), (
        f"downloading a log file the instance never wrote gave {got!r}"
    )

    present = _listed(rds, ident, name.rsplit("/", 1)[-1])
    assert name in present, (
        f"listing with FilenameContains set to part of {name!r} did not return it: {present!r}"
    )
    listed = _listed(rds, ident, "sim2real-never-written")
    assert listed == [], f"the refused download left a log file listed: {listed!r}"

    after = _whole(rds, ident, name)
    assert after.startswith(control), (
        f"the listed log file {name!r} no longer downloads from its start after the refusal: "
        f"{after[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
