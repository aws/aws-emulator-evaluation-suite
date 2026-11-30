"""lf-governed-table-get-table-denied-without-lf-grant-and-describe-grant-restores-it."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "lf-governed-table-get-table-denied-without-lf-grant-and-describe-grant-restores-it"
GROUP = "lf-catalog-enforcement"
SERVICES = ["glue", "iam", "lakeformation"]

_READER_ACTIONS = ["glue:GetDatabase", "glue:GetTable", "glue:GetTables", "lakeformation:GetDataAccess"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A reader with glue:GetTable and lakeformation:GetDataAccess gets AccessDeniedException on a
    table with no IAM_ALLOWED_PRINCIPALS or Lake Formation grant, yet reads one that has
    IAM_ALLOWED_PRINCIPALS; a DESCRIBE grant on the governed table then lets the read through.
    """
    governed_db = _database(ctx, governed=True)
    open_db = _database(ctx, governed=False)
    for db in (governed_db, open_db):
        _parquet_table(ctx, db, "usage_events", f"s3://{ctx.unique_name('sim2real-absent-')}/u/")
    reader = _role(ctx, trust_service=None,
                   inline=[{"Effect": "Allow", "Action": _READER_ACTIONS, "Resource": "*"}])
    glue = ctx.client("glue", creds=_assume(ctx, reader))

    # Barrier and positive control in one: the reader's own IAM policy has propagated once it can
    # read the IAM_ALLOWED_PRINCIPALS table. Until then an IAM refusal would carry the SAME code as
    # the Lake Formation refusal under test, so nothing is asserted on the governed table before it.
    control = _settled(lambda: glue.get_table(DatabaseName=open_db, Name="usage_events"),
                       until="OK", timeout_s=_PROPAGATION_DEADLINE_S)
    assert control == "OK", f"the reader could not read the open table (got {control!r})"

    err = _error(lambda: glue.get_table(DatabaseName=governed_db, Name="usage_events"))
    want = ("AccessDeniedException",
            "Insufficient Lake Formation permission(s): Required Describe on usage_events")
    assert err == want, (
        f"GetTable on a governed table with no Lake Formation grant returned {err!r}, "
        f"expected {want!r}")

    _grant(ctx, reader, {"Table": {"DatabaseName": governed_db, "Name": "usage_events"}},
           ["DESCRIBE"])
    after = _settled(lambda: glue.get_table(DatabaseName=governed_db, Name="usage_events"),
                     until="OK", timeout_s=60.0)
    assert after == "OK", f"after granting DESCRIBE the read still returned {after!r}"


#: IAM principal propagation into Lake Formation and STS is eventual; every retry below is bounded
#: and keyed to the one refusal that propagation produces.
_PROPAGATION_DEADLINE_S = 120.0


def _error(fn) -> tuple:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error")


def _code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (a negative's shape)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error code")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code — for asserting either side of a transition."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _sql_name(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-gluelf-")
    # us-east-1 is named only because S3 refuses a LocationConstraint for that one region.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]})
    return name


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Teardown: an already-deleted bucket is fine; any other failure raises."""
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _database(ctx, *, governed: bool) -> str:
    """governed=True sets an EMPTY CreateTableDefaultPermissions, so tables here get no
    IAM_ALLOWED_PRINCIPALS grant and Lake Formation enforces its own permissions on them. The
    account-wide DataLakeSettings are left alone: a concurrent check would inherit a change."""
    glue = ctx.client("glue")
    name = _sql_name(ctx, "sim2real_gluelf_")
    db_input = {"Name": name}
    if governed:
        db_input["CreateTableDefaultPermissions"] = []
    glue.create_database(DatabaseInput=db_input, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_database(Name=name)))
    return name


#: A parquet table partitioned by service and date, for checks that exercise only the catalog;
#: a check whose job reads rows uses _csv_table.
_PARQUET_COLUMNS = [
    {"Name": "accountarn", "Type": "string"}, {"Name": "accountid", "Type": "string"},
    {"Name": "accountname", "Type": "string"}, {"Name": "eventname", "Type": "string"},
    {"Name": "eventtype", "Type": "string"}, {"Name": "timestamp", "Type": "bigint"},
    {"Name": "consoleregion", "Type": "string"},
]
_PARTITION_KEYS = [{"Name": "serviceid", "Type": "string"}, {"Name": "eventdate", "Type": "date"}]


def _parquet_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "parquet", "compressionType": "snappy",
                       "typeOfData": "file"},
        "PartitionKeys": _PARTITION_KEYS,
        "StorageDescriptor": {
            "Columns": _PARQUET_COLUMNS, "Location": location,
            "InputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat",
            "SerdeInfo": {
                "SerializationLibrary": "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe",
                "Parameters": {"serialization.format": "1"}},
            "Compressed": True}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _csv_table(ctx, db: str, name: str, location: str) -> str:
    glue = ctx.client("glue")
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv", "EXTERNAL": "TRUE"},
        "StorageDescriptor": {
            "Columns": [{"Name": "accountid", "Type": "string"},
                        {"Name": "eventname", "Type": "string"},
                        {"Name": "timestamp", "Type": "bigint"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}}}})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_table(DatabaseName=db, Name=name)))
    return name


def _quiet(fn) -> None:
    """Teardown: already gone is fine (a table the database delete cascaded to); any other
    failure raises."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - re-raised unless the resource is already gone
        if "NotFound" not in type(exc).__name__ and "not found" not in str(exc).lower():
            raise


def _role(ctx, *, trust_service: str | None, managed: tuple = (), inline: list | None = None) -> str:
    """A role trusted by `trust_service`, or by this account when None (so the check can assume it).
    One cleanup undoes everything attached to it, registered before the first attach."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluelf-")
    principal = ({"Service": trust_service} if trust_service
                 else {"AWS": f"arn:aws:iam::{ctx.account}:root"})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": principal,
                                                "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for policy in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=f"arn:aws:iam::aws:policy/{policy}")
    if inline:
        iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": inline}))
    return arn


def _delete_role(ctx, name: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
    from botocore.exceptions import ClientError

    iam = ctx.client("iam")
    try:
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _grant(ctx, principal: str, resource: dict, permissions: list) -> None:
    """Lake Formation resolves a fresh role against IAM with a lag ('Invalid principal'); retry
    that refusal only, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    lf = ctx.client("lakeformation")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": principal},
                                 Resource=resource, Permissions=permissions)
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException"
                    and "Invalid principal" in err.get("Message", "")) \
                    or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: lf.revoke_permissions(
        Principal={"DataLakePrincipalIdentifier": principal}, Resource=resource,
        Permissions=permissions)))


def _assume(ctx, role_arn: str) -> dict:
    """Credentials for role_arn. A fresh role's trust policy is not assumable at once; retry the
    AccessDenied that produces, inside a bounded deadline."""
    from botocore.exceptions import ClientError

    sts = ctx.client("sts")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            cr = sts.assume_role(RoleArn=role_arn,
                                 RoleSessionName=ctx.unique_name("s2r-"))["Credentials"]
            return {"aws_access_key_id": cr["AccessKeyId"],
                    "aws_secret_access_key": cr["SecretAccessKey"],
                    "aws_session_token": cr["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            time.sleep(3)


def _settled(fn, *, until: str, timeout_s: float = 60.0) -> str:
    """Poll fn()'s outcome ("OK" or an error code) until it equals `until`; return the last seen.
    Absorbs a fresh session's IAM propagation; an outcome that never equals `until` is returned
    for the caller's assertion to fail on."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = _outcome(fn)
        if last == until:
            return last
        time.sleep(3)
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
