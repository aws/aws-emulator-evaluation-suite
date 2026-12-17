"""data-quality-evaluation-config-rejected-without-lake-formation-describe-on-its-table."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "data-quality-evaluation-config-rejected-without-lake-formation-describe-on-its-table"
GROUP = "lf-data-quality-describe"
SERVICES = ["glue", "lakeformation"]

#: A yearly schedule, so the configuration holds no evaluation run while the check owns it.
_YEARLY = "cron(0 0 1 1 ? *)"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes mean it is already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _refused(fn) -> tuple[str, str]:
    """(code, message) of a call that must fail; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _until_accepted(fn, codes: tuple[str, ...], what: str):
    """``fn()`` retried on ``codes`` while a new role or grant propagates; at most 10 tries."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _table(glue, db: str, name: str) -> None:
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "Parameters": {"classification": "csv"},
        "StorageDescriptor": {"Columns": [{"Name": "sku", "Type": "string"},
                                          {"Name": "qty", "Type": "int"}]}})


def _holders(lf, account: str, db: str, name: str) -> dict:
    """Principal -> permissions Lake Formation lists on one table."""
    found: dict = {}
    kwargs = {"Resource": {"Table": {"CatalogId": account, "DatabaseName": db, "Name": name}}}
    while True:
        page = lf.list_permissions(**kwargs)
        for row in page["PrincipalResourcePermissions"]:
            pid = row["Principal"]["DataLakePrincipalIdentifier"]
            found.setdefault(pid, set()).update(row["Permissions"])
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDataQualityEvaluationConfig refuses a role without Lake Formation DESCRIBE on the
    target table with AccessDeniedException and creates nothing; the same request is accepted
    for a table the role holds DESCRIBE on, and for the refused table once DESCRIBE is granted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/data-quality-catalog-monitoring-getting-started.html
    """
    glue, lf, iam = ctx.client("glue"), ctx.client("lakeformation"), ctx.client("iam")

    db = ctx.unique_name("sim2real_xsvc_dqlf_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": db, "CreateTableDefaultPermissions": []},
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    _table(glue, db, "granted")
    _table(glue, db, "withheld")

    holders = _holders(lf, ctx.account, db, "withheld")
    assert "IAM_ALLOWED_PRINCIPALS" not in holders, (
        f"the table carries an IAM_ALLOWED_PRINCIPALS grant, so Lake Formation does not decide "
        f"access to it; holders were {sorted(holders)!r}")

    role = ctx.unique_name("sim2real-xsvc-dqlf-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role}", (
        f"CreateRole returned an ARN of an unexpected form: {role_arn!r}")
    iam.put_role_policy(RoleName=role, PolicyName="catalog-read", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["glue:GetDatabase", "glue:GetTable", "glue:GetTables",
                       "glue:GetPartitions", "lakeformation:GetDataAccess"],
            "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="catalog-read"), "NoSuchEntity"))

    def describe_grant(table: str) -> None:
        lf.grant_permissions(Principal={"DataLakePrincipalIdentifier": role_arn},
                             Resource={"Table": {"CatalogId": ctx.account, "DatabaseName": db,
                                                 "Name": table}},
                             Permissions=["DESCRIBE"])

    # Lake Formation names a just-created role an invalid principal until IAM propagates it.
    _until_accepted(lambda: describe_grant("granted"), ("InvalidInputException",),
                    "the DESCRIBE grant to the new role")

    def config(name: str, table: str) -> dict:
        return {"Name": name, "Level": "TABLE", "Role": role_arn,
                "Triggers": ["SCHEDULE"], "ScheduleExpression": _YEARLY,
                "DataSource": {"GlueTables": {"CatalogId": ctx.account, "DatabaseName": db,
                                              "TableNamePattern": table}},
                "Tags": {"sim2real": CHECK}}

    # Control: the role holds DESCRIBE on this table, so the configuration is accepted.
    control = ctx.unique_name("sim2real-xsvc-dqlf-")
    made = _until_accepted(
        lambda: glue.create_data_quality_evaluation_config(**config(control, "granted")),
        ("AccessDeniedException", "InvalidInputException"), "the control configuration")
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_evaluation_config(Name=control),
                             "EntityNotFoundException"))
    assert made["Name"] == control, f"the control configuration answered {made!r}"

    refused = ctx.unique_name("sim2real-xsvc-dqlf-")
    # Glue can still answer that it cannot assume the new role on one call after accepting it
    # on another; only that propagation answer is retried.
    for attempt in range(10):
        code, message = _refused(
            lambda: glue.create_data_quality_evaluation_config(**config(refused, "withheld")))
        if code != "InvalidInputException" or attempt == 9:
            break
        time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_evaluation_config(Name=refused),
                             "EntityNotFoundException"))
    assert (code, message) == (
        "AccessDeniedException",
        f"Data quality evaluation configuration role {role_arn} does not have the Lake "
        f"Formation DESCRIBE permission on the table {db}.withheld: Insufficient Lake "
        f"Formation permission(s): Required Describe on withheld"), (
        f"a role without DESCRIBE on the table was answered {code!r}: {message!r}")

    absent, _ = _refused(lambda: glue.get_data_quality_evaluation_config(Name=refused))
    assert absent == "EntityNotFoundException", (
        f"the refused configuration was read back anyway, answering {absent!r}")

    describe_grant("withheld")
    holders = _holders(lf, ctx.account, db, "withheld")
    assert holders.get(role_arn) == {"DESCRIBE"}, (
        f"after the grant the role holds {sorted(holders.get(role_arn, []))!r} on the table")

    made = _until_accepted(
        lambda: glue.create_data_quality_evaluation_config(**config(refused, "withheld")),
        ("AccessDeniedException",), "the configuration after the DESCRIBE grant")
    assert made["Name"] == refused, f"the configuration after the grant answered {made!r}"
    read = glue.get_data_quality_evaluation_config(Name=refused)
    assert (read["Level"], read["DataSource"]["GlueTables"]["DatabaseName"],
            read["DataSource"]["GlueTables"]["TableNamePattern"]) == ("TABLE", db, "withheld"), (
        f"the configuration reads back as Level {read['Level']!r} on {read['DataSource']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
