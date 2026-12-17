"""log-file-portion-rejects-a-listed-name-written-another-way."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-rejects-a-listed-name-written-another-way"
GROUP = "logging"
SERVICES = ["rds"]

_TAGS = [{"Key": "sim2real", "Value": "log-name-forms"}]
_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")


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
    subnets = ctx.unique_name("sim2real-lnf-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real log name forms",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, subnets))
    ident = ctx.unique_name("sim2real-lnf-")
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="Nf" + secrets.token_urlsafe(20),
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


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a success raises, quoting what came back."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the call was expected to be refused but returned {len(resp.get('LogFileData') or '')} "
        f"character(s) of log data"
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A log file is found only by the exact name RDS lists: the same file named with a leading
    slash, without its directory or with a trailing space is refused as DBLogFileNotFoundFault.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    ident = _launch(ctx, rds)
    name = _largest_log(rds, ident)
    folder, sep, base = name.partition("/")
    assert sep and folder and base, f"the listed log file name {name!r} has no directory part"

    def first_line(log_name):
        return rds.download_db_log_file_portion(
            DBInstanceIdentifier=ident, LogFileName=log_name, Marker="0", NumberOfLines=1
        )

    control = first_line(name).get("LogFileData") or ""
    assert control.strip(), f"the listed log file {name!r} returned no first line: {control!r}"

    for variant in ("/" + name, base, name + " "):
        got = _refusal(lambda v=variant: first_line(v))
        assert got == (
            "DBLogFileNotFoundFault",
            f"DBLog File: {variant} is not found on the DB instance",
        ), f"reading the listed file as {variant!r} gave {got!r}"

    again = first_line(name).get("LogFileData")
    assert again == control, (
        f"the listed name read {again!r} after the refusals, not its first line {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
