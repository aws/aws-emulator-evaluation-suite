"""search-tables-lists-every-column-under-a-describe-only-grant."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-tables-lists-every-column-under-a-describe-only-grant"
GROUP = "lf-catalog-search"
SERVICES = ["glue", "lakeformation"]

_WAIT_S = 150.0
_COLUMNS = [
    {"Name": "ticket_id", "Type": "string", "Comment": "support ticket key"},
    {"Name": "opened_at", "Type": "timestamp", "Comment": "when the ticket was raised"},
    {"Name": "priority", "Type": "int", "Comment": "one is the most urgent"},
]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, ok, what: str, budget_s: float = _WAIT_S):
    """Read until ``ok(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _outcome(fn) -> str:
    """``OK`` when ``fn()`` succeeds, else its error code."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _hits(glue, database: str) -> dict:
    """SearchTables filtered to ``database``: table name to the column list it carries."""
    out, token = {}, None
    while True:
        kwargs = {"Filters": [{"Key": "DatabaseName", "Value": database}], "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.search_tables(**kwargs)
        for t in page["TableList"]:
            if t["DatabaseName"] == database:
                out[t["Name"]] = [
                    (c["Name"], c["Type"], c.get("Comment"))
                    for c in t["StorageDescriptor"]["Columns"]]
        token = page.get("NextToken")
        if not token:
            return out


def _assumable_role(ctx, iam) -> str:
    """A role this account may assume, allowed the catalog reads by IAM and nothing else."""
    name = ctx.unique_name("sim2real-xsvc-lfcol-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="catalog-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["glue:SearchTables", "glue:GetTable", "glue:GetTables"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-read"), "NoSuchEntity"))
    return arn


def _assume(ctx, role_arn: str) -> dict:
    """Credentials of ``role_arn``; a fresh trust policy refuses AssumeRole for a short while."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="column-reader")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _grant(ctx, lf, role_arn: str, resource: dict, permissions: list[str]) -> None:
    """Grant and register the revoke; a just-created role is first called an invalid principal."""
    principal = {"DataLakePrincipalIdentifier": role_arn}
    for attempt in range(10):
        try:
            lf.grant_permissions(Principal=principal, Resource=resource, Permissions=permissions)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lf.revoke_permissions(
        Principal=principal, Resource=resource, Permissions=permissions),
        "EntityNotFoundException", "InvalidInputException"))


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Under a DESCRIBE-only table grant, SearchTables returns every column with its type and
    comment; under a SELECT grant on one column, it returns only that column.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_SearchTables.html
    """
    glue, lf, iam = ctx.client("glue"), ctx.client("lakeformation"), ctx.client("iam")
    base = ctx.unique_name("sim2real_lfcol_").replace("-", "_").lower()
    database = f"{base}_db"
    described, narrowed = f"{base}_tickets", f"{base}_escalations"

    # No default grant on new tables: Lake Formation alone decides who sees them.
    glue.create_database(DatabaseInput={"Name": database, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    for table in (described, narrowed):
        glue.create_table(DatabaseName=database, TableInput={
            "Name": table, "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "csv"},
            "StorageDescriptor": {"Columns": _COLUMNS,
                                  "Location": f"s3://{base.replace('_', '-')}/{table}/"}})
        ctx.on_cleanup(_teardown(lambda t=table: glue.delete_table(DatabaseName=database, Name=t),
                                 "EntityNotFoundException"))
    full = [(c["Name"], c["Type"], c["Comment"]) for c in _COLUMNS]
    owner = _until(lambda: _hits(glue, database), lambda h: len(h) == 2,
                   "the creator's search for both tables")
    assert owner == {described: full, narrowed: full}, f"the creator's search returned {owner!r}"

    role_arn = _assumable_role(ctx, iam)
    _grant(ctx, lf, role_arn, {"Table": {"DatabaseName": database, "Name": described}},
           ["DESCRIBE"])
    _grant(ctx, lf, role_arn, {"TableWithColumns": {
        "DatabaseName": database, "Name": narrowed, "ColumnNames": ["ticket_id"]}}, ["SELECT"])
    reader = ctx.client("glue", creds=_assume(ctx, role_arn))
    _until(lambda: _outcome(lambda: _hits(reader, database)), lambda o: o == "OK",
           "the reader's SearchTables permission")

    seen = _until(lambda: _hits(reader, database), lambda h: len(h) == 2,
                  "the reader's search for both granted tables")
    assert seen[described] == full, (
        f"under DESCRIBE alone the reader's search carried columns {seen[described]!r}, "
        f"expected all of {full!r}")
    assert seen[narrowed] == [full[0]], (
        f"under SELECT on ticket_id alone the reader's search carried {seen[narrowed]!r}, "
        f"expected only {[full[0]]!r}")
    direct = reader.get_table(DatabaseName=database, Name=described)["Table"]
    direct_cols = [(c["Name"], c["Type"], c.get("Comment"))
                   for c in direct["StorageDescriptor"]["Columns"]]
    assert direct_cols == full, f"GetTable by the reader carried {direct_cols!r}, expected {full!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
