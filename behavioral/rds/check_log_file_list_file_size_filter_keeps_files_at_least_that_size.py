"""log-file-list-file-size-filter-keeps-files-at-least-that-size."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-list-file-size-filter-keeps-files-at-least-that-size"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-list-size-filter"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro")
# Far above any log a new instance can write, so no file can pass it.
_HUGE = 10**12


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
    group = ctx.unique_name("sim2real-szf-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log list size filter",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-szf-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Sz" + secrets.token_urlsafe(18),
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
    """The unfiltered listing, once two files in it hold different nonzero sizes."""
    until = time.monotonic() + _cap(ctx, 300)
    while True:
        files = _files(rds, ident)
        if len({f["Size"] for f in files if f["Size"] > 0}) >= 2:
            return files
        assert time.monotonic() < until, (
            f"no two log files of the instance hold different nonzero sizes: {files!r}"
        )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDBLogFiles with FileSize keeps a file whose Size equals that value and every larger
    one, leaves out each file below it, and lists none for a size above every file.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBLogFiles.html
    """
    rds = ctx.client("rds")
    ident = _instance(ctx, rds)
    before = _sized_listing(ctx, rds, ident)
    smallest = min((f for f in before if f["Size"] > 0), key=lambda f: f["Size"])
    bound = smallest["Size"]
    larger = max(before, key=lambda f: f["Size"])
    sized_before = {f["LogFileName"] for f in before if f["Size"] > 0}

    # Log files only grow, so every file that held at least `bound` bytes still does.
    at_bound = _files(rds, ident, FileSize=bound)
    kept = {f["LogFileName"] for f in at_bound}
    assert sized_before <= kept, (
        f"FileSize={bound} left out file(s) {sorted(sized_before - kept)!r} holding at least "
        f"{bound} bytes; it listed {sorted(kept)!r}"
    )
    assert smallest["LogFileName"] in kept, (
        f"FileSize={bound} left out {smallest['LogFileName']!r}, whose Size was exactly {bound}"
    )

    above = bound + 1
    over = _files(rds, ident, FileSize=above)
    over_names = {f["LogFileName"] for f in over}
    # The larger file held more than `bound` bytes before this read and log files only grow.
    assert larger["LogFileName"] in over_names, (
        f"FileSize={above} left out {larger['LogFileName']!r}, which held {larger['Size']} bytes; "
        f"it listed {sorted(over_names)!r}"
    )
    under = [(f["LogFileName"], f["Size"]) for f in over if f["Size"] < above]
    assert under == [], f"FileSize={above} listed file(s) smaller than {above}: {under!r}"

    none = _files(rds, ident, FileSize=_HUGE)
    assert none == [], f"FileSize={_HUGE} still listed {[f['LogFileName'] for f in none]!r}"
    after = {f["LogFileName"] for f in _files(rds, ident)}
    assert after >= sized_before, (
        f"the unfiltered listing lost sized files between reads: {sorted(sized_before - after)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
