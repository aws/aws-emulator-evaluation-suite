"""lf-select-grant-alone-restores-get-table-no-describe-required."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "lf-select-grant-alone-restores-get-table-no-describe-required"
GROUP = "lf-catalog-enforcement"
SERVICES = ["glue", "iam", "lakeformation"]

_READER_ACTIONS = ["glue:GetDatabase", "glue:GetTable", "glue:GetTables"]
#: IAM principal propagation into Lake Formation and STS is eventual; every retry below is
#: bounded and keyed to the one refusal that propagation produces.
_PROPAGATION_DEADLINE_S = 120.0


@tags("axis:happy-path", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A reader refused GetTable on a governed table with no grant is let through by a SELECT
    grant alone: Lake Formation does not require a separate DESCRIBE for catalog metadata once
    the data-level permission is held.
    """
    governed_db = _database(ctx, governed=True)
    open_db = _database(ctx, governed=False)
    for db in (governed_db, open_db):
        _parquet_table(ctx, db, "usage_events", f"s3://{ctx.unique_name('sim2real-absent-')}/u/")
    reader_arn = _role(ctx, inline=_READER_ACTIONS)
    glue = ctx.client("glue", creds=_assume(ctx, reader_arn))

    # Barrier and positive control in one: the reader's own IAM policy has propagated once it can
    # read the IAM_ALLOWED_PRINCIPALS table. Until then an IAM refusal would carry the SAME code as
    # the Lake Formation refusal under test, so nothing is asserted on the governed table before it.
    control = _settled(lambda: glue.get_table(DatabaseName=open_db, Name="usage_events"),
                       until="OK", timeout_s=_PROPAGATION_DEADLINE_S)
    assert control == "OK", f"the reader could not read the open table (got {control!r})"

    code, message = _error(lambda: glue.get_table(DatabaseName=governed_db, Name="usage_events"))
    want = ("AccessDeniedException",
           "Insufficient Lake Formation permission(s): Required Describe on usage_events")
    assert (code, message) == want, (
        f"GetTable on a governed table with no grant returned {(code, message)!r}, "
        f"expected {want!r}")

    # The only change before the retry: a SELECT grant, never a DESCRIBE grant.
    _grant(ctx, reader_arn, {"Table": {"DatabaseName": governed_db, "Name": "usage_events"}},
          ["SELECT"])
    after = _settled(lambda: glue.get_table(DatabaseName=governed_db, Name="usage_events"),
                     until="OK", timeout_s=60.0)
    assert after == "OK", f"after granting SELECT alone the read still returned {after!r}"


# ===== helpers (self-contained) =====


def _error(fn) -> tuple[str, str]:
    """(code, message) of the AWS error fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call succeeded; real AWS refuses it, so there is no error")


def _outcome(fn) -> str:
    """"OK" when fn() succeeds, else the AWS error code -- for asserting either side of a
    transition."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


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


def _sql_name(ctx, prefix: str) -> str:
    return ctx.unique_name(prefix).replace("-", "_").lower()


def _database(ctx, *, governed: bool) -> str:
    """governed=True is an EMPTY CreateTableDefaultPermissions, so tables created here get no
    IAM_ALLOWED_PRINCIPALS grant and Lake Formation enforces its own permissions on them. The
    account-global DataLakeSettings are never touched (a concurrent check in the same account
    would inherit the change)."""
    glue = ctx.client("glue")
    name = _sql_name(ctx, "sim2real_gluelf_")
    db_input = {"Name": name}
    if governed:
        db_input["CreateTableDefaultPermissions"] = []
    glue.create_database(DatabaseInput=db_input, Tags={"sim2real": "true"})
    ctx.on_cleanup(lambda: _quiet(lambda: glue.delete_database(Name=name)))
    return name


#: A parquet table partitioned by service and date, for a check that exercises only the catalog.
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


def _quiet(fn) -> None:
    """Teardown: already gone is fine (a table the database delete cascaded to); any other
    failure raises."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - re-raised unless the resource is already gone
        if "NotFound" not in type(exc).__name__ and "not found" not in str(exc).lower():
            raise


def _role(ctx, *, inline: list[str]) -> str:
    """A role this account can assume, with one inline policy over `inline` actions."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gluelf-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": "true"}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17",
         "Statement": [{"Effect": "Allow", "Action": inline, "Resource": "*"}]}))
    return arn


def _delete_role(ctx, name: str) -> None:
    """Teardown: already gone is not a leak; any other failure raises."""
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


def _grant(ctx, principal: str, resource: dict, permissions: list,
          timeout_s: float = _PROPAGATION_DEADLINE_S) -> None:
    """Lake Formation resolves a fresh role against IAM with a lag ('Invalid principal'); retry
    that refusal only, inside a bounded deadline."""
    lf = ctx.client("lakeformation")
    deadline = time.monotonic() + timeout_s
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


def _assume(ctx, role_arn: str, timeout_s: float = _PROPAGATION_DEADLINE_S) -> dict:
    """Credentials for role_arn. A fresh role's trust policy is not assumable at once; retry the
    AccessDenied that produces, inside a bounded deadline."""
    sts = ctx.client("sts")
    deadline = time.monotonic() + timeout_s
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
