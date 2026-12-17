"""delete-column-statistics-for-table-with-delete-table-only-denied-until-update-table-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-column-statistics-for-table-with-delete-table-only-denied-until-update-table-granted"
GROUP = "authorization"
SERVICES = ["glue", "iam"]

_SESSION = "sim2real-stats-deleter"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_permitted(fn):
    """Call ``fn`` until a fresh grant or session has propagated: at most 10 tries, backing off."""
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                    "AccessDenied", "AccessDeniedException", "UnrecognizedClientException") \
                    or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 12))
    raise AssertionError("unreachable")


def _caller(ctx, iam, sts, prefix: str, actions: list, resources: list):
    """A role of this account granted ``actions`` on ``resources``, as a Glue client signed by it."""
    name = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stats-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="stats-access"), "NoSuchEntity"))
    creds = _until_permitted(lambda: sts.assume_role(
        RoleArn=arn, RoleSessionName=_SESSION))["Credentials"]
    return ctx.client("glue", creds={"aws_access_key_id": creds["AccessKeyId"],
                                     "aws_secret_access_key": creds["SecretAccessKey"],
                                     "aws_session_token": creds["SessionToken"]})


def _id_statistics() -> dict:
    return {"ColumnName": "order_id", "ColumnType": "bigint", "AnalyzedTime": time.time(),
            "StatisticsData": {"Type": "LONG", "LongColumnStatisticsData": {
                "MinimumValue": 10, "MaximumValue": 70, "NumberOfNulls": 2,
                "NumberOfDistinctValues": 7}}}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteColumnStatisticsForTable is authorized as glue:UpdateTable: a caller holding only
    glue:DeleteTable is refused and the statistics stay; its twin with UpdateTable deletes them.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    db = ctx.unique_name("sim2real_xsvc_dcs_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "orders"
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {"Columns": [{"Name": "order_id", "Type": "bigint"},
                                          {"Name": "region", "Type": "string"}]}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.update_column_statistics_for_table(DatabaseName=db, TableName=table,
                                            ColumnStatisticsList=[_id_statistics()])

    arn_base = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    scope = [f"{arn_base}:catalog", f"{arn_base}:database/{db}",
             f"{arn_base}:table/{db}/{table}"]
    documented = ["glue:GetTable", "glue:DeleteTable", "glue:DeleteColumnStatisticsForTable"]
    limited = _caller(ctx, iam, sts, "sim2real-xsvc-dcs-", documented, scope)
    # The twin differs from the limited caller by glue:UpdateTable alone.
    updater = _caller(ctx, iam, sts, "sim2real-xsvc-dcsu-", documented + ["glue:UpdateTable"],
                      scope)
    for who in (limited, updater):
        seen = _until_permitted(lambda c=who: c.get_table(DatabaseName=db, Name=table))["Table"]
        assert seen["Name"] == table, f"a caller read table {seen['Name']!r}, expected {table!r}"

    def delete_stats(client):
        return client.delete_column_statistics_for_table(
            DatabaseName=db, TableName=table, ColumnName="order_id")

    code, message = _refusal(lambda: delete_stats(limited))
    # The session ARN before the clause and the policy-type wording after it vary by caller.
    denied = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    assert (code, denied) == ("AccessDeniedException",
                              f"glue:UpdateTable on resource: {arn_base}:catalog"), (
        f"a caller holding DeleteTable and DeleteColumnStatisticsForTable was answered "
        f"{code!r}, denying {denied!r}")

    kept = glue.get_column_statistics_for_table(DatabaseName=db, TableName=table,
                                                ColumnNames=["order_id"])
    longs = [c["StatisticsData"]["LongColumnStatisticsData"] for c in kept["ColumnStatisticsList"]]
    assert [(s["MinimumValue"], s["MaximumValue"], s["NumberOfDistinctValues"]) for s in longs] \
        == [(10, 70, 7)], f"after the refused delete the order_id statistics read {longs!r}"

    _until_permitted(lambda: delete_stats(updater))

    gone = glue.get_column_statistics_for_table(DatabaseName=db, TableName=table,
                                                ColumnNames=["order_id"])
    assert gone["ColumnStatisticsList"] == [], (
        f"statistics remain after the permitted delete: {gone['ColumnStatisticsList']!r}")
    missing = [e["ColumnName"] for e in gone["Errors"]]
    assert missing == ["order_id"], f"the read reports errors for {missing!r}, expected order_id"
    still = glue.get_table(DatabaseName=db, Name=table)["Table"]
    assert [c["Name"] for c in still["StorageDescriptor"]["Columns"]] == ["order_id", "region"], (
        "deleting column statistics changed the table's columns")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
