"""lf-list-permissions-principal-filter-attributes-iam-allowed-principals-grant-to-the-principal."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "lf-list-permissions-principal-filter-attributes-iam-allowed-principals-grant-to-the-principal"
GROUP = "lf-grant-representation"
SERVICES = ["glue", "iam", "lakeformation"]


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPermissions with a Principal filter attributes a database's IAM_ALLOWED_PRINCIPALS grant
    to the role while client-side filtering finds nothing, until that grant is revoked; on the
    governed table both routes agree (DESCRIBE + column-wildcard SELECT, or nothing).
    """
    lf = ctx.client("lakeformation")
    db = _database(ctx, governed=True)
    _parquet_table(ctx, db, "usage_events", f"s3://{ctx.unique_name('sim2real-absent-')}/u/")
    granted = _role(ctx, trust_service="glue.amazonaws.com")
    ungranted = _role(ctx, trust_service="glue.amazonaws.com")
    table = {"Table": {"DatabaseName": db, "Name": "usage_events"}}
    db_res = {"Database": {"Name": db}}
    _grant(ctx, granted, table, ["SELECT", "DESCRIBE"])

    def listing(resource, principal=None):
        out, token = [], None
        while True:
            kw = {"Resource": resource}
            if principal:
                kw["Principal"] = {"DataLakePrincipalIdentifier": principal}
            if token:
                kw["NextToken"] = token
            resp = _list_resolving(lf, kw)
            out.extend(resp.get("PrincipalResourcePermissions") or [])
            token = resp.get("NextToken")
            if not token:
                return out

    def summary(entries):
        return sorted((e["Principal"]["DataLakePrincipalIdentifier"], next(iter(e["Resource"])),
                       tuple(sorted(e.get("Permissions") or []))) for e in entries)

    def client_side(resource, principal):
        return summary([e for e in listing(resource)
                        if e["Principal"]["DataLakePrincipalIdentifier"] == principal])

    # The governed table: both routes agree.
    want = [(granted, "Table", ("DESCRIBE",)), (granted, "TableWithColumns", ("SELECT",))]
    assert summary(listing(table, granted)) == want, (
        f"server-side listing for the granted role: {summary(listing(table, granted))!r}")
    assert client_side(table, granted) == want, (
        f"client-side listing for the granted role: {client_side(table, granted)!r}")
    assert summary(listing(table, ungranted)) == [] and client_side(table, ungranted) == [], (
        f"the ungranted role must hold nothing on the governed table: server "
        f"{summary(listing(table, ungranted))!r}, client {client_side(table, ungranted)!r}")

    # The database still carries IAM_ALLOWED_PRINCIPALS: the routes disagree.
    everyone = summary(listing(db_res))
    assert ("IAM_ALLOWED_PRINCIPALS", "Database", ("ALL",)) in everyone, (
        f"the database must carry the default IAM_ALLOWED_PRINCIPALS grant: {everyone!r}")
    server = summary(listing(db_res, ungranted))
    assert server == [(ungranted, "Database", ("ALL",))], (
        f"the Principal filter must attribute the IAM_ALLOWED_PRINCIPALS grant to the role, "
        f"got {server!r}")
    assert client_side(db_res, ungranted) == [], (
        f"no entry names the role itself, yet client-side found {client_side(db_res, ungranted)!r}")

    # Remove the group grant: the attribution goes with it.
    lf.revoke_permissions(Principal={"DataLakePrincipalIdentifier": "IAM_ALLOWED_PRINCIPALS"},
                          Resource=db_res, Permissions=["ALL"])
    after = _poll(lambda: summary(listing(db_res, ungranted)), lambda s: s != server,
                  timeout_s=60.0, interval_s=3.0, description="the revoke is reflected")
    assert after == [], f"after revoking IAM_ALLOWED_PRINCIPALS the role still holds {after!r}"


def _list_resolving(lf, kw: dict) -> dict:
    """ListPermissions, retrying only the 'Invalid principal' refusal a role created seconds ago
    gets while Lake Formation cannot yet resolve it against IAM (the never-granted role's first
    use is this call)."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            return lf.list_permissions(**kw)
        except ClientError as exc:
            err = exc.response["Error"]
            if not (err["Code"] == "InvalidInputException"
                    and "Invalid principal" in err.get("Message", "")) \
                    or time.monotonic() > deadline:
                raise
            time.sleep(3)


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
