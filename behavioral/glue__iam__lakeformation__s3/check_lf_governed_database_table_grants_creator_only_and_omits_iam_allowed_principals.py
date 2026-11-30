"""lf-governed-database-table-grants-creator-only-and-omits-iam-allowed-principals."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "lf-governed-database-table-grants-creator-only-and-omits-iam-allowed-principals"
GROUP = "lf-governance-config"
SERVICES = ["glue", "lakeformation"]

#: What Lake Formation records for the creator of a table, measured: the table-level set, grantable,
#: plus SELECT on a column wildcard.
_CREATOR_TABLE_PERMS = ["ALL", "ALTER", "DELETE", "DESCRIBE", "DROP", "INSERT"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table created in a database with empty CreateTableDefaultPermissions carries NO
    IAM_ALLOWED_PRINCIPALS grant — only the creator's own grantable permissions — while the same
    table in a database that inherits the default does carry IAM_ALLOWED_PRINCIPALS ALL.
    """
    me = ctx.client("sts").get_caller_identity()["Arn"]
    found = {}
    for governed in (True, False):
        db = _database(ctx, governed=governed)
        _parquet_table(ctx, db, "usage_events", f"s3://{ctx.unique_name('sim2real-absent-')}/u/")
        perms = _table_permissions(ctx, db, "usage_events")
        found[governed] = perms
        assert len(perms) >= 2, (
            f"the creator must hold table and column-wildcard permissions, ListPermissions "
            f"returned {perms!r}")

    gov = found[True]
    iap = [p for p in gov if p[0] == "IAM_ALLOWED_PRINCIPALS"]
    assert iap == [], f"a governed-database table must carry no IAM_ALLOWED_PRINCIPALS grant: {iap!r}"
    principals = sorted({p[0] for p in gov})
    assert principals == [me], f"only the creator {me!r} may hold permissions, saw {principals!r}"
    table_level = [p for p in gov if p[1] == "Table"]
    assert len(table_level) == 1 and table_level[0][2] == _CREATOR_TABLE_PERMS, (
        f"creator's table-level permissions {table_level!r}, expected {_CREATOR_TABLE_PERMS!r}")
    assert table_level[0][3] == _CREATOR_TABLE_PERMS, (
        f"the creator's permissions must be grantable, saw grant option {table_level[0][3]!r}")
    column_level = [p for p in gov if p[1] == "TableWithColumns"]
    assert [p[2] for p in column_level] == [["SELECT"]], (
        f"creator's column-wildcard permissions {column_level!r}, expected one SELECT entry")

    ctl_iap = [p for p in found[False] if p[0] == "IAM_ALLOWED_PRINCIPALS"]
    assert ctl_iap == [("IAM_ALLOWED_PRINCIPALS", "Table", ["ALL"], [])], (
        f"a table in a database inheriting the default must carry IAM_ALLOWED_PRINCIPALS ALL "
        f"(not grantable), saw {ctl_iap!r}")


def _table_permissions(ctx, db: str, table: str) -> list:
    """(principal, resource kind, sorted perms, sorted grantable) for every entry on the table."""
    lf = ctx.client("lakeformation")
    out, token = [], None
    while True:
        kw = {"Resource": {"Table": {"DatabaseName": db, "Name": table}}}
        if token:
            kw["NextToken"] = token
        resp = lf.list_permissions(**kw)
        for p in resp.get("PrincipalResourcePermissions") or []:
            kind = next(iter(p["Resource"]))
            out.append((p["Principal"]["DataLakePrincipalIdentifier"], kind,
                        sorted(p.get("Permissions") or []),
                        sorted(p.get("PermissionsWithGrantOption") or [])))
        token = resp.get("NextToken")
        if not token:
            return sorted(out)


#: IAM principal propagation into Lake Formation and STS is eventual; every retry below is bounded
#: and keyed to the one refusal that propagation produces.
_PROPAGATION_DEADLINE_S = 120.0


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
    """governed=True is the per-database form of the scenario's account-wide fault: an EMPTY
    CreateTableDefaultPermissions, so tables created here get no IAM_ALLOWED_PRINCIPALS grant and
    Lake Formation enforces its own permissions on them. The account-global DataLakeSettings are
    never touched (a concurrent check in the same account would inherit the change)."""
    glue = ctx.client("glue")
    name = _sql_name(ctx, "sim2real_gluelf_")
    db_input = {"Name": name}
    if governed:
        db_input["CreateTableDefaultPermissions"] = []
    glue.create_database(DatabaseInput=db_input, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_database(Name=name)))
    return name


#: The scenario's table schema (stacks/glue/glue_4hc72iv0v.ts): parquet, partitioned by service and
#: date. Used where only the CATALOG is exercised; a check whose job reads rows uses _CSV_TABLE.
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
    """Teardown: already gone is fine (a table the database delete cascaded to, a revoke on a
    table the database delete took with it); any other failure raises."""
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
    A fresh session can be refused for reasons that are not the decision under test (its own
    identity policy propagating); this absorbs that, and never turns a wrong answer right: an
    outcome that never equals `until` is returned for the caller's assertion to fail on."""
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
