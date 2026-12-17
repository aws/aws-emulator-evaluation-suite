"""log-file-portion-reads-a-non-positive-line-count-as-no-limit."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-reads-a-non-positive-line-count-as-no-limit"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-nonpositive-lines"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
# A Marker RDS hands out reads as two decimal fields: a prefix, a colon, then a position.
_ISSUED = re.compile(r"([0-9]+):([0-9]+)")
# The line counts at and below zero the check sends.
_NON_POSITIVE = (0, -1)


def _wait_cap(ctx, wanted_s):
    """The seconds a wait may take: wanted_s, or what the run leaves less a margin."""
    left = ctx.time_left()
    return wanted_s if left is None else max(1.0, min(wanted_s, left - 10.0))


def _instance_or_none(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(ctx, rds, ident):
    """Delete with no final snapshot, then wait until RDS no longer knows the instance."""
    try:
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    give_up = time.monotonic() + _wait_cap(ctx, 1500)
    while (found := _instance_or_none(rds, ident)) is not None:
        if time.monotonic() > give_up:
            raise RuntimeError(f"{ident} still reads {found.get('DBInstanceStatus')!r} after delete")
        time.sleep(2)


def _delete_subnet_group(rds, name):
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _orderable_class(rds, version):
    for klass in _CLASSES:
        if rds.describe_orderable_db_instance_options(
            Engine="postgres", EngineVersion=version, DBInstanceClass=klass
        ).get("OrderableDBInstanceOptions"):
            return klass
    raise AssertionError(f"no class of {_CLASSES!r} is orderable for postgres {version}")


def _launch(ctx, rds):
    """A private single-AZ postgres instance of the smallest orderable class, once available."""
    version = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    klass = _orderable_class(rds, version)
    subnets = ctx.unique_name("sim2real-npl-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real non-positive line count",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, subnets))
    ident = ctx.unique_name("sim2real-npl-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Nl" + secrets.token_urlsafe(20),
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        DBSubnetGroupName=subnets,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, ident))
    give_up = time.monotonic() + _wait_cap(ctx, 1200)
    while True:
        status = (_instance_or_none(rds, ident) or {}).get("DBInstanceStatus")
        if status == "available":
            return ident
        assert time.monotonic() < give_up, f"instance never became available; last {status!r}"
        time.sleep(2)


def _largest_log(rds, ident):
    """The listed log file holding the most bytes, once one holds any."""
    give_up = time.monotonic() + 300
    while True:
        listed = [
            f
            for page in rds.get_paginator("describe_db_log_files").paginate(
                DBInstanceIdentifier=ident
            )
            for f in page.get("DescribeDBLogFiles", [])
        ]
        nonempty = [f for f in listed if (f.get("Size") or 0) > 0]
        if nonempty:
            return max(nonempty, key=lambda f: f["Size"])["LogFileName"]
        assert time.monotonic() < give_up, f"no listed log file holds bytes: {listed!r}"
        time.sleep(2)


def _settled_read(rds, ident, name):
    """A whole read from Marker '0' that two reads in a row agree on, so the file is not growing."""
    prev = None
    for _ in range(10):
        resp = rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, Marker="0"
        )
        if prev is not None and resp.get("LogFileData") == prev.get("LogFileData"):
            return resp
        prev = resp
        time.sleep(2)
    raise AssertionError(f"log file {name!r} kept changing across 10 whole reads")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """NumberOfLines of 0 or below is read as no line limit: from Marker '0' it returns the whole
    file with nothing pending, the same as a read with no NumberOfLines, while 1 returns one line.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _launch(ctx, rds)
    name = _largest_log(rds, ident)

    whole = _settled_read(rds, ident, name)
    assert whole.get("AdditionalDataPending") is False, (
        f"a fresh instance's log read from Marker '0' left data pending: "
        f"{whole.get('AdditionalDataPending')!r}"
    )
    text = whole.get("LogFileData") or ""
    lines = text.splitlines(keepends=True)
    assert len(lines) >= 2, f"log file {name!r} holds {len(lines)} line(s); two are needed"
    assert _ISSUED.fullmatch(whole.get("Marker") or ""), (
        f"the read to the end of the file issued the Marker {whole.get('Marker')!r}"
    )

    one = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0", NumberOfLines=1
    )
    assert one.get("LogFileData") == lines[0], (
        f"NumberOfLines=1 from Marker '0' returned {one.get('LogFileData')!r}, not {lines[0]!r}"
    )
    assert one.get("AdditionalDataPending") is True, (
        f"NumberOfLines=1 of a {len(lines)}-line file reported AdditionalDataPending="
        f"{one.get('AdditionalDataPending')!r}"
    )

    answered = {}
    for count in _NON_POSITIVE:
        resp = rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=name, Marker="0", NumberOfLines=count
        )
        got = resp.get("LogFileData") or ""
        assert got.startswith(text), (
            f"NumberOfLines={count} from Marker '0' returned {len(got.splitlines())} line(s) "
            f"that do not begin with the file's {len(lines)} lines: {got[:200]!r}"
        )
        assert resp.get("AdditionalDataPending") is False, (
            f"NumberOfLines={count} reported AdditionalDataPending="
            f"{resp.get('AdditionalDataPending')!r}, not a read to the end"
        )
        assert _ISSUED.fullmatch(resp.get("Marker") or ""), (
            f"NumberOfLines={count} issued the Marker {resp.get('Marker')!r}"
        )
        answered[count] = got

    later = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0"
    ).get("LogFileData") or ""
    for count, got in answered.items():
        assert later.startswith(got), (
            f"the file re-read whole does not begin with what NumberOfLines={count} returned; "
            f"{len(later.splitlines())} line(s) now, {len(got.splitlines())} then"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
