"""log-file-list-pages-one-file-at-a-time-for-max-records-one."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-list-pages-one-file-at-a-time-for-max-records-one"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-list-single-page"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro")
# Page sizes outside the 20..100 range other RDS listings enforce.
_OUTSIDE = (19, 101)
_MAX_PAGES = 30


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
    group = ctx.unique_name("sim2real-lsp-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log list single file pages",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-lsp-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Sp" + secrets.token_urlsafe(18),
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeDBLogFiles honours MaxRecords=1: each page holds one file, its Marker opens the next,
    and the pages together name every log file once; 19 and 101 are accepted as page sizes too.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeDBLogFiles.html
    """
    rds = ctx.client("rds")
    ident = _instance(ctx, rds)
    _sized_listing(ctx, rds, ident)
    # Every file the unfiltered listing names, empty ones included; files are not removed here.
    names = {f["LogFileName"] for f in _files(rds, ident)}
    assert len(names) >= 2, f"the instance lists {sorted(names)!r}; paging needs two files"

    pages, markers, marker = [], [], None
    while True:
        assert len(pages) < _MAX_PAGES, f"MaxRecords=1 did not end within {_MAX_PAGES} pages"
        kwargs = {"Marker": marker} if marker else {}
        resp = rds.describe_db_log_files(DBInstanceIdentifier=ident, MaxRecords=1, **kwargs)
        page = [f["LogFileName"] for f in resp["DescribeDBLogFiles"]]
        assert len(page) <= 1, f"MaxRecords=1 returned page {len(pages) + 1} with {page!r}"
        pages.append(page)
        marker = resp.get("Marker")
        if len(pages) == 1:
            assert isinstance(marker, str) and marker, (
                f"MaxRecords=1 over {len(names)} files answered page 1 with Marker {marker!r}"
            )
        if not marker:
            break
        assert marker not in markers, f"page {len(pages)} repeated the Marker of an earlier page"
        markers.append(marker)

    listed = [n for page in pages for n in page]
    assert len(listed) == len(set(listed)), f"MaxRecords=1 pages repeated a file: {listed!r}"
    assert names <= set(listed), (
        f"MaxRecords=1 pages {pages!r} left out {sorted(names - set(listed))!r}"
    )

    # Resuming from the first page's Marker answers the second page again.
    again = rds.describe_db_log_files(DBInstanceIdentifier=ident, MaxRecords=1, Marker=markers[0])
    second = [f["LogFileName"] for f in again["DescribeDBLogFiles"]]
    assert second == pages[1], f"the first Marker resumed with {second!r}, not page 2 {pages[1]!r}"

    for size in _OUTSIDE:
        wide = {f["LogFileName"] for f in _files(rds, ident, MaxRecords=size)}
        assert names <= wide, f"MaxRecords={size} left out {sorted(names - wide)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
