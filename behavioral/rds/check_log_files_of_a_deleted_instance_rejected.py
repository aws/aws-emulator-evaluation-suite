"""log-files-of-a-deleted-instance-rejected."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-files-of-a-deleted-instance-rejected"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-files-deleted-instance"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro")


def _cap(ctx, want_s):
    """want_s, shortened to the runner's remaining time less a margin for the failure message."""
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 15.0))


def _status(rds, ident):
    """The instance's status, or None when RDS reports it not found."""
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise
    return found[0]["DBInstanceStatus"]


def _drop_instance(ctx, rds, ident):
    """Delete without a final snapshot, then wait for not-found so the subnet group can go."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    until = time.monotonic() + _cap(ctx, 1500)
    while (state := _status(rds, ident)) is not None:
        if time.monotonic() > until:
            raise RuntimeError(f"instance {ident} still reads {state!r} after its delete")
        time.sleep(2)


def _drop_subnet_group(rds, name):
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _instance(ctx, rds):
    """A private postgres instance of the smallest orderable class, polled to available."""
    version = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    klass = next(
        (
            c for c in _CLASSES
            if rds.describe_orderable_db_instance_options(
                Engine="postgres", EngineVersion=version, DBInstanceClass=c
            )["OrderableDBInstanceOptions"]
        ),
        None,
    )
    assert klass is not None, f"no class of {_CLASSES!r} is orderable for postgres {version!r}"
    group = ctx.unique_name("sim2real-ldi-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log files of a deleted instance",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-ldi-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Di" + secrets.token_urlsafe(18),
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        DBSubnetGroupName=group,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, ident))
    until = time.monotonic() + _cap(ctx, 1200)
    while (state := _status(rds, ident)) != "available":
        assert time.monotonic() < until, f"instance {ident} did not become available: {state!r}"
        time.sleep(2)
    return ident


def _files(rds, ident, **filters):
    """Every log file entry the listing returns under ``filters``, across all pages."""
    out = []
    for page in rds.get_paginator("describe_db_log_files").paginate(
        DBInstanceIdentifier=ident, **filters
    ):
        out += page["DescribeDBLogFiles"]
    return out


def _sized_listing(ctx, rds, ident):
    """The unfiltered listing, once at least one file in it holds bytes."""
    until = time.monotonic() + _cap(ctx, 300)
    while True:
        files = _files(rds, ident)
        if any(f["Size"] > 0 for f in files):
            return files
        assert time.monotonic() < until, f"no log file of the instance holds bytes: {files!r}"
        time.sleep(2)


def _first_refusal(ctx, fn):
    """(code, message) of the first error ``fn`` raises, polling while the deleted instance still serves."""
    until = time.monotonic() + _cap(ctx, 300)
    while True:
        try:
            fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        assert time.monotonic() < until, "the deleted instance's log files were still served"
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once its instance is deleted, listing or downloading its log files is refused with
    DBInstanceNotFound naming the identifier, though both served the same file before the delete.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _instance(ctx, rds)
    files = _sized_listing(ctx, rds, ident)
    name = max((f for f in files if f["Size"] > 0), key=lambda f: f["Size"])["LogFileName"]
    served = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0"
    )
    assert served.get("LogFileData"), f"{name!r} served no data while its instance was available"

    _drop_instance(ctx, rds, ident)
    want = ("DBInstanceNotFound", f"DBInstance not found: {ident}")
    listing = _first_refusal(ctx, lambda: rds.describe_db_log_files(DBInstanceIdentifier=ident))
    assert listing == want, f"listing a deleted instance's log files gave {listing!r}, not {want!r}"
    download = _first_refusal(
        ctx,
        lambda: rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, Marker="0"
        ),
    )
    assert download == want, f"downloading {name!r} after the delete gave {download!r}, not {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
