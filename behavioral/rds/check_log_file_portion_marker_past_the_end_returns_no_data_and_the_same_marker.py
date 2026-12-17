"""log-file-portion-marker-past-the-end-returns-no-data-and-the-same-marker."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-marker-past-the-end-returns-no-data-and-the-same-marker"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-marker-past-end"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
# A Marker RDS hands out reads as two decimal fields: a prefix, a colon, then a position.
_ISSUED = re.compile(r"([0-9]+):([0-9]+)")
# How far past the file's end the made-up position sits; a fresh instance's log is far smaller.
_BEYOND = 50_000_000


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
    subnets = ctx.unique_name("sim2real-mpe-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real marker past the end",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, subnets))
    ident = ctx.unique_name("sim2real-mpe-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Mk" + secrets.token_urlsafe(20),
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


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A well-formed Marker positioned past the end of a log file is answered with no data, nothing
    pending and that same Marker, and the Markers RDS issued still resume the file line by line.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _launch(ctx, rds)
    name = _largest_log(rds, ident)

    def portion(**kw):
        return rds.download_db_log_file_portion(DBInstanceIdentifier=ident, LogFileName=name, **kw)

    whole = portion(Marker="0")
    assert whole.get("AdditionalDataPending") is False, (
        f"a fresh instance's log read from Marker '0' left data pending: "
        f"{whole.get('AdditionalDataPending')!r}"
    )
    text = whole.get("LogFileData") or ""
    lines = text.splitlines(keepends=True)
    assert len(lines) >= 2, f"log file {name!r} holds {len(lines)} line(s); two are needed"
    end = _ISSUED.fullmatch(whole.get("Marker") or "")
    assert end, f"the read to the end of the file issued the Marker {whole.get('Marker')!r}"

    head = portion(Marker="0", NumberOfLines=1)
    assert head.get("LogFileData") == lines[0], (
        f"one line from Marker '0' was {head.get('LogFileData')!r}, not {lines[0]!r}"
    )
    issued = head.get("Marker") or ""
    assert _ISSUED.fullmatch(issued), f"the one-line read issued the Marker {issued!r}"
    assert head.get("AdditionalDataPending") is True, (
        f"a {len(lines)}-line file read one line in reported AdditionalDataPending="
        f"{head.get('AdditionalDataPending')!r}"
    )

    beyond = f"{end.group(1)}:{int(end.group(2)) + _BEYOND}"
    past = portion(Marker=beyond, NumberOfLines=1)
    assert (past.get("LogFileData") or "") == "", (
        f"a Marker {_BEYOND} positions past the end returned data: {past.get('LogFileData')!r}"
    )
    assert past.get("AdditionalDataPending") is False, (
        f"a Marker past the end reported AdditionalDataPending={past.get('AdditionalDataPending')!r}"
    )
    assert past.get("Marker") == beyond, (
        f"a Marker past the end was answered with Marker {past.get('Marker')!r}, not {beyond!r}"
    )

    nxt = portion(Marker=issued, NumberOfLines=1)
    assert nxt.get("LogFileData") == lines[1], (
        f"the issued Marker resumed with {nxt.get('LogFileData')!r}, not the second line "
        f"{lines[1]!r}"
    )
    after = portion(Marker="0").get("LogFileData") or ""
    assert after.startswith(text), (
        f"the file re-read from Marker '0' no longer begins with the {len(lines)} lines read "
        f"before; it now holds {len(after.splitlines())}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
