"""log-file-portion-rejects-the-instance-arn-as-its-identifier."""

from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "log-file-portion-rejects-the-instance-arn-as-its-identifier"
GROUP = "logging"
SERVICES = ["rds"]

_LABEL = [{"Key": "sim2real", "Value": "log-portion-arn-identifier"}]
_CANDIDATE_CLASSES = ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small")
_ARN = re.compile(r"arn:aws[a-z-]*:rds:[a-z0-9-]+:[0-9]{12}:db:(?P<ident>[a-z][a-z0-9-]*)")
_TOO_LONG = (
    "The parameter DBInstanceIdentifier is not a valid identifier because it is longer than "
    "63 characters."
)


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


def _drop_subnet_group(rds, name):
    """Delete the subnet group, backing off while a deleted instance still holds it."""
    pause = 2.0
    for attempt in range(10):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _refusal(fn):
    """(code, message, status) of the error fn raises; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message"), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but answered {out!r}")


def _instance_class(rds, version):
    for klass in _CANDIDATE_CLASSES:
        options = rds.describe_orderable_db_instance_options(
            Engine="postgres", EngineVersion=version, DBInstanceClass=klass
        ).get("OrderableDBInstanceOptions", [])
        if options:
            return klass
    raise AssertionError(f"no class of {_CANDIDATE_CLASSES!r} is orderable for postgres {version}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DownloadDBLogFilePortion takes the instance identifier only: the instance's ARN, which
    DescribeDBInstances accepts for the same instance, is refused as an over-long identifier.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DownloadDBLogFilePortion.html
    """
    rds = ctx.client("rds")
    version = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)[
        "DBEngineVersions"
    ][0]["EngineVersion"]
    klass = _instance_class(rds, version)

    subnets = ctx.unique_name("sim2real-logarn-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets,
        DBSubnetGroupDescription="sim2real log portion by ARN",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_LABEL,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, subnets))

    ident = ctx.unique_name("sim2real-logarn-")
    created = rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword="La" + secrets.token_urlsafe(20),
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        DeletionProtection=False,
        DBSubnetGroupName=subnets,
        Tags=_LABEL,
    )["DBInstance"]
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, ident))
    arn = created.get("DBInstanceArn")
    shape = _ARN.fullmatch(arn or "")
    assert shape and shape["ident"] == ident and f":{ctx.account}:" in arn, (
        f"CreateDBInstance returned DBInstanceArn of shape {arn!r}, not this instance's db ARN"
    )
    # The refusal below is by length, so it holds only for an ARN past the identifier limit.
    assert len(arn) > 63, f"the instance ARN is {len(arn)} characters, within the 63 allowed"

    stop = time.monotonic() + _remaining(ctx, 1200)
    while True:
        status = (_describe(rds, ident) or {}).get("DBInstanceStatus")
        if status == "available":
            break
        assert time.monotonic() < stop, f"instance {ident} did not become available: {status!r}"
        time.sleep(2)

    files = []
    for page in rds.get_paginator("describe_db_log_files").paginate(DBInstanceIdentifier=ident):
        files += page.get("DescribeDBLogFiles", [])
    assert files, f"RDS lists no log file for the available instance {ident}"
    name = max(files, key=lambda f: f.get("Size") or 0)["LogFileName"]

    control = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0", NumberOfLines=1
    )
    first_line = control.get("LogFileData") or ""
    assert len(first_line.splitlines()) == 1, (
        f"the identifier read one line of {name!r} as {first_line!r}"
    )

    by_arn = _describe(rds, arn)
    assert by_arn is not None and by_arn["DBInstanceIdentifier"] == ident, (
        f"DescribeDBInstances given the instance ARN answered "
        f"{None if by_arn is None else by_arn.get('DBInstanceIdentifier')!r}, not the instance"
    )

    got = _refusal(lambda: rds.download_db_log_file_portion(
        DBInstanceIdentifier=arn, LogFileName=name, Marker="0", NumberOfLines=1
    ))
    assert got == ("InvalidParameterValue", _TOO_LONG, 400), (
        f"downloading a log portion with the instance ARN as DBInstanceIdentifier gave {got!r}"
    )

    again = rds.download_db_log_file_portion(
        DBInstanceIdentifier=ident, LogFileName=name, Marker="0", NumberOfLines=1
    )
    assert again.get("LogFileData") == first_line, (
        f"after the refusal, the identifier read the first line as {again.get('LogFileData')!r}, "
        f"not {first_line!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
