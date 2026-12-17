"""search-tables-returns-only-tables-the-caller-holds-a-lake-formation-grant-on."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-tables-returns-only-tables-the-caller-holds-a-lake-formation-grant-on"
GROUP = "lf-catalog-search"
SERVICES = ["glue", "lakeformation"]

_WAIT_S = 150.0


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


def _found(glue, database: str) -> list[str]:
    """Names of the tables SearchTables returns when filtered to ``database``."""
    names, token = [], None
    while True:
        kwargs = {"Filters": [{"Key": "DatabaseName", "Value": database}], "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = glue.search_tables(**kwargs)
        names += [t["Name"] for t in page["TableList"] if t["DatabaseName"] == database]
        token = page.get("NextToken")
        if not token:
            return sorted(names)


def _reader_role(ctx, iam) -> str:
    """A role this account may assume whose IAM policy allows the catalog reads, nothing more."""
    name = ctx.unique_name("sim2real-xsvc-lfsrch-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="catalog-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["glue:SearchTables", "glue:GetDatabase", "glue:GetTable",
                       "glue:GetTables"]}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="catalog-read"), "NoSuchEntity"))
    return arn


def _session(ctx, role_arn: str) -> dict:
    """Credentials of ``role_arn``; a fresh trust policy refuses AssumeRole for a short while."""
    sts = ctx.client("sts")
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName="catalog-reader")["Credentials"]
            return {"aws_access_key_id": c["AccessKeyId"],
                    "aws_secret_access_key": c["SecretAccessKey"],
                    "aws_session_token": c["SessionToken"]}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _grant_describe(ctx, lf, role_arn: str, database: str, table: str) -> None:
    """DESCRIBE on one table; Lake Formation calls a just-created role an invalid principal."""
    principal = {"DataLakePrincipalIdentifier": role_arn}
    resource = {"Table": {"DatabaseName": database, "Name": table}}
    for attempt in range(10):
        try:
            lf.grant_permissions(Principal=principal, Resource=resource, Permissions=["DESCRIBE"])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lf.revoke_permissions(
        Principal=principal, Resource=resource, Permissions=["DESCRIBE"]),
        "EntityNotFoundException", "InvalidInputException"))


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """SearchTables filters by Lake Formation grants: a reader without one finds none of two tables
    in a database that grants nothing by default, and a DESCRIBE grant on one surfaces only that one.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_SearchTables.html
    """
    glue, lf, iam = ctx.client("glue"), ctx.client("lakeformation"), ctx.client("iam")
    token = ctx.unique_name("sim2real_lfsrch_").replace("-", "_").lower()
    database = f"{token}_db"
    granted, withheld = f"{token}_orders", f"{token}_refunds"

    # An empty default list keeps IAM_ALLOWED_PRINCIPALS off new tables, so Lake Formation decides.
    glue.create_database(DatabaseInput={"Name": database, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database),
                             "EntityNotFoundException"))
    for table in (granted, withheld):
        glue.create_table(DatabaseName=database, TableInput={
            "Name": table, "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "json"},
            "StorageDescriptor": {"Columns": [{"Name": "order_id", "Type": "string"}],
                                  "Location": f"s3://{token.replace('_', '-')}/{table}/"}})
        ctx.on_cleanup(_teardown(lambda t=table: glue.delete_table(DatabaseName=database, Name=t),
                                 "EntityNotFoundException"))

    owner_view = _until(lambda: _found(glue, database),
                        lambda names: names == sorted([granted, withheld]),
                        "the table creator's search for both tables")
    assert owner_view == sorted([granted, withheld]), f"creator found {owner_view!r}"

    role_arn = _reader_role(ctx, iam)
    reader = ctx.client("glue", creds=_session(ctx, role_arn))
    # The reader's IAM policy is live once SearchTables stops refusing it.
    _until(lambda: _outcome(lambda: _found(reader, database)), lambda o: o == "OK",
           "the reader's SearchTables permission")
    before = _found(reader, database)
    assert before == [], f"with no Lake Formation grant the reader found {before!r}, expected none"

    _grant_describe(ctx, lf, role_arn, database, granted)
    after = _until(lambda: _found(reader, database), lambda names: names != [],
                   "the reader's search after the DESCRIBE grant")
    assert after == [granted], (
        f"after a grant on {granted!r} alone the reader found {after!r}, expected only that table")
    owner_after = _found(glue, database)
    assert owner_after == sorted([granted, withheld]), (
        f"the creator's search changed to {owner_after!r} after a grant to someone else")


def _outcome(fn) -> str:
    """``OK`` when ``fn()`` succeeds, else its error code."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
