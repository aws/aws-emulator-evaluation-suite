"""deleted-data-quality-evaluation-config-is-not-found-and-name-reusable."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-data-quality-evaluation-config-is-not-found-and-name-reusable"
GROUP = "data-quality"
SERVICES = ["glue"]


def _guard(undo, *gone: str):
    """Run ``undo``; only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answered = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answered!r}")


def _account_masked(message: str) -> str:
    """The message with any 12-digit account id shown as ``<account>``, so no identity is graded."""
    return re.sub(r"\b\d{12}\b", "<account>", message)


def _role_arn(ctx, iam, role: str, database: str, table: str) -> str:
    iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_guard(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    scope = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    iam.put_role_policy(
        RoleName=role,
        PolicyName="evaluate-one-table",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetDatabase"],
                           "Resource": [f"{scope}:catalog", f"{scope}:database/{database}",
                                        f"{scope}:table/{database}/{table}"]}],
        }),
    )
    ctx.on_cleanup(_guard(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="evaluate-one-table"),
        "NoSuchEntity",
    ))
    return iam.get_role(RoleName=role)["Role"]["Arn"]


def _create_config(ctx, glue, name: str, database: str, table: str, role_arn: str) -> None:
    """Create the configuration, retrying only while the new role is not yet assumable."""
    for attempt in range(8):
        try:
            glue.create_data_quality_evaluation_config(
                Name=name,
                Level="TABLE",
                DataSource={"GlueTables": {"CatalogId": ctx.account, "DatabaseName": database,
                                           "TableNamePattern": table}},
                ManagedRulesetName="SIMPLE",
                Triggers=["SCHEDULE"],
                ScheduleExpression="cron(10 6 1 1 ? *)",
                Role=role_arn,
                NumberOfWorkers=2,
                Timeout=20,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            # a role created moments ago is refused as unassumable until IAM propagates it
            propagating = exc.response["Error"]["Message"].startswith("Unable to assume role")
            if exc.response["Error"]["Code"] != "InvalidInputException" or not propagating:
                raise
            if attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """After DeleteDataQualityEvaluationConfig, reading or deleting the configuration again is
    refused as not found, and the freed name can be used for a new configuration at once.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")

    database = ctx.unique_name("sim2real_dqec_db_").lower().replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database, "Description": "orders catalog"})
    ctx.on_cleanup(_guard(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "orders_daily"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "StorageDescriptor": {
                "Columns": [{"Name": "order_id", "Type": "bigint"},
                            {"Name": "placed_at", "Type": "timestamp"}],
                "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
                "SerdeInfo": {
                    "SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                },
            },
        },
    )
    ctx.on_cleanup(_guard(
        lambda: glue.delete_table(DatabaseName=database, Name=table), "EntityNotFoundException"
    ))

    role_arn = _role_arn(ctx, iam, ctx.unique_name("sim2real-dqec-role-"), database, table)

    name = ctx.unique_name("sim2real-dqec-")
    _create_config(ctx, glue, name, database, table, role_arn)
    ctx.on_cleanup(_guard(
        lambda: glue.delete_data_quality_evaluation_config(Name=name), "EntityNotFoundException"
    ))

    before = glue.get_data_quality_evaluation_config(Name=name)
    assert before["Name"] == name, f"the live configuration read back as {before['Name']!r}"
    assert before["Triggers"] == ["SCHEDULE"], f"live Triggers {before.get('Triggers')!r}"

    glue.delete_data_quality_evaluation_config(Name=name)
    gone = (
        "EntityNotFoundException",
        f"Cannot find data quality evaluation configuration in account <account> with name {name}",
    )

    code, message = _refusal(lambda: glue.get_data_quality_evaluation_config(Name=name))
    assert (code, _account_masked(message)) == gone, (
        f"reading the deleted configuration answered {code!r}: {message!r}"
    )
    code, message = _refusal(lambda: glue.delete_data_quality_evaluation_config(Name=name))
    assert (code, _account_masked(message)) == gone, (
        f"deleting the deleted configuration again answered {code!r}: {message!r}"
    )

    _create_config(ctx, glue, name, database, table, role_arn)
    again = glue.get_data_quality_evaluation_config(Name=name)
    assert again["Name"] == name and again["Timeout"] == 20, (
        f"the reused name read back as {again['Name']!r} with Timeout {again.get('Timeout')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
