"""log-file-portion-pages-follow-the-marker-with-no-line-lost."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-pages-follow-the-marker-with-no-line-lost"
GROUP = "logging"
SERVICES = ["rds"]

_LABEL = [{"Key": "sim2real", "Value": "log-portion-paging"}]
_SMALL_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
_MAX_PAGES = 30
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
    group = ctx.unique_name("sim2real-logpage-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real log portion paging",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(rds, group))
    ident = ctx.unique_name("sim2real-logpage-")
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
    """Paging a log file NumberOfLines at a time from Marker "0", each page's Marker opens the next
    and the joined pages reproduce the file's lines in order, none repeated or lost.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _make_instance(ctx, rds)
    name = _fullest_log(rds, ident)

    before = _whole(rds, ident, name)
    before_lines = before.splitlines(keepends=True)
    assert len(before_lines) >= 2, (
        f"log file {name!r} holds {len(before_lines)} line(s); paging needs at least two"
    )
    # Several pages whatever the file's length; a page never exceeds this many lines.
    per_page = max(1, len(before_lines) // 4)

    pages = []
    markers = ["0"]
    while True:
        assert len(pages) < _MAX_PAGES, (
            f"paging {name!r} {per_page} line(s) at a time did not end within {_MAX_PAGES} pages"
        )
        resp = rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, Marker=markers[-1],
            NumberOfLines=per_page,
        )
        data = resp.get("LogFileData") or ""
        pages.append(data)
        nxt = resp.get("Marker")
        assert isinstance(nxt, str) and _MARKER_FORM.fullmatch(nxt), (
            f"page {len(pages)} carried the Marker {nxt!r}, not of the form <digits>:<digits>"
        )
        if not resp.get("AdditionalDataPending"):
            break
        assert nxt not in markers, (
            f"page {len(pages)} reported more data pending but its Marker {nxt!r} does not move "
            f"past the markers already issued {markers!r}"
        )
        assert len(data.splitlines()) == per_page, (
            f"page {len(pages)} of {name!r}, with more data pending, held "
            f"{len(data.splitlines())} line(s) rather than the {per_page} asked for"
        )
        markers.append(nxt)
    end_marker = nxt

    assert len(pages) >= 2, (
        f"{len(before_lines)} line(s) read {per_page} at a time came back in {len(pages)} page(s)"
    )
    for i, data in enumerate(pages, 1):
        assert len(data.splitlines()) <= per_page, (
            f"page {i} held {len(data.splitlines())} line(s), more than NumberOfLines={per_page}"
        )
    joined = "".join(pages)
    after = _whole(rds, ident, name)
    # The file only grows, so the pages lie between a whole read taken before and one taken after.
    assert joined.startswith(before), (
        f"the joined pages ({len(joined.splitlines())} lines) do not begin with the "
        f"{len(before_lines)} lines read whole before paging; first pages {pages[:2]!r}"
    )
    assert after.startswith(joined), (
        f"the joined pages ({len(joined.splitlines())} lines) are not the start of the file read "
        f"whole after paging ({len(after.splitlines())} lines); last page {pages[-1]!r}"
    )

    # The second page re-read from the Marker that opened it: the Marker, not a call count, picks it.
    second = pages[1].splitlines(keepends=True)
    reread = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker=markers[1], NumberOfLines=len(second),
    )
    assert reread.get("LogFileData") == pages[1], (
        f"re-reading {len(second)} line(s) from the Marker that opened page 2 returned "
        f"{reread.get('LogFileData')!r}, not page 2 {pages[1]!r}"
    )

    gained = after[len(joined):].splitlines(keepends=True)
    tail = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker=end_marker, NumberOfLines=per_page,
    )
    latest = _whole(rds, ident, name)
    if gained:
        # The file grew past the pages before this read: resuming must return those lines first.
        want = min(per_page, len(gained))
        tail_data = tail.get("LogFileData")
        assert isinstance(tail_data, str) and tail_data.startswith("".join(gained[:want])), (
            f"resuming from the last page's Marker returned {tail_data!r}, not the {want} line(s) "
            f"the file gained after the pages, starting {gained[0]!r}"
        )
        assert latest.startswith(joined + tail_data), (
            f"resuming from the last page's Marker returned {tail_data!r}, which does not continue "
            f"the file where the pages ended"
        )
    elif latest == after:
        # Nothing was written since the pages: the end of the file has no lines and stays put.
        assert not tail.get("LogFileData"), (
            f"resuming at the end of an unchanged file returned {tail.get('LogFileData')!r}"
        )
        assert tail.get("Marker") == end_marker, (
            f"resuming at the end of an unchanged file moved the Marker from {end_marker!r} to "
            f"{tail.get('Marker')!r}"
        )
        assert tail.get("AdditionalDataPending") is False, (
            f"resuming at the end of an unchanged file reported AdditionalDataPending="
            f"{tail.get('AdditionalDataPending')!r}"
        )
    else:
        # Lines arrived between the whole reads; whatever the resume returned continues the pages.
        tail_data = tail.get("LogFileData") or ""
        assert latest.startswith(joined + tail_data), (
            f"resuming from the last page's Marker returned {tail_data!r}, which does not continue "
            f"the file where the pages ended"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
