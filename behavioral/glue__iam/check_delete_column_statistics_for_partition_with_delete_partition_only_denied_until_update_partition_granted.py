"""delete-column-statistics-for-partition-with-delete-partition-only-denied-until-update-partition-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = ("delete-column-statistics-for-partition-with-delete-partition-only-denied-until-"
         "update-partition-granted")
GROUP = "authorization"
SERVICES = ["glue", "iam"]

_DAY = ["2026-01-05"]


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


def _refused_with(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; raises if ``fn`` succeeds instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _after_propagation(fn):
    """Retry ``fn`` while a fresh grant or session token propagates; 10 tries with backoff."""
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


def _signed_as(ctx, iam, sts, prefix: str, actions: list, resources: list):
    """A Glue client signed by a new role of this account allowed ``actions`` on ``resources``."""
    role = ctx.unique_name(prefix)
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="partition-stats", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resources}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="partition-stats"),
        "NoSuchEntity"))
    issued = _after_propagation(lambda: sts.assume_role(
        RoleArn=role_arn, RoleSessionName="sim2real-partition-stats"))["Credentials"]
    return ctx.client("glue", creds={"aws_access_key_id": issued["AccessKeyId"],
                                     "aws_secret_access_key": issued["SecretAccessKey"],
                                     "aws_session_token": issued["SessionToken"]})


def _amount_stats() -> dict:
    return {"ColumnName": "amount", "ColumnType": "double", "AnalyzedTime": time.time(),
            "StatisticsData": {"Type": "DOUBLE", "DoubleColumnStatisticsData": {
                "MinimumValue": 0.5, "MaximumValue": 99.5, "NumberOfNulls": 1,
                "NumberOfDistinctValues": 12}}}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteColumnStatisticsForPartition is authorized as glue:UpdatePartition: a caller with
    only glue:DeletePartition is refused and the statistics stay; a twin adding it deletes them.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    db = ctx.unique_name("sim2real_xsvc_dcsp_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    table = "payments"
    columns = [{"Name": "amount", "Type": "double"}]
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "PartitionKeys": [{"Name": "day", "Type": "string"}],
        "StorageDescriptor": {"Columns": columns, "Location": "s3://amzn-s3-demo-bucket/payments/"}})
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))
    glue.create_partition(DatabaseName=db, TableName=table, PartitionInput={
        "Values": _DAY, "StorageDescriptor": {
            "Columns": columns, "Location": "s3://amzn-s3-demo-bucket/payments/day=2026-01-05/"}})
    ctx.on_cleanup(_teardown(
        lambda: glue.delete_partition(DatabaseName=db, TableName=table, PartitionValues=_DAY),
        "EntityNotFoundException"))
    glue.update_column_statistics_for_partition(DatabaseName=db, TableName=table,
                                                PartitionValues=_DAY,
                                                ColumnStatisticsList=[_amount_stats()])

    prefix = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    scope = [f"{prefix}:catalog", f"{prefix}:database/{db}", f"{prefix}:table/{db}/{table}"]
    documented = ["glue:GetPartition", "glue:DeletePartition",
                  "glue:DeleteColumnStatisticsForPartition"]
    narrow = _signed_as(ctx, iam, sts, "sim2real-xsvc-dcsp-", documented, scope)
    # The twin's grant adds glue:UpdatePartition and nothing else.
    wider = _signed_as(ctx, iam, sts, "sim2real-xsvc-dcspu-",
                       documented + ["glue:UpdatePartition"], scope)
    for caller in (narrow, wider):
        # Each caller's partition read works first, so a refusal below is not propagation.
        part = _after_propagation(lambda c=caller: c.get_partition(
            DatabaseName=db, TableName=table, PartitionValues=_DAY))["Partition"]
        assert part["Values"] == _DAY, f"a caller read partition {part['Values']!r}"

    def delete_stats(client):
        return client.delete_column_statistics_for_partition(
            DatabaseName=db, TableName=table, PartitionValues=_DAY, ColumnName="amount")

    code, message = _refused_with(lambda: delete_stats(narrow))
    # Only the action and resource are graded; the session and policy-type wording vary.
    clause = message.partition(" is not authorized to perform: ")[2].split(" because ", 1)[0]
    assert (code, clause) == ("AccessDeniedException",
                              f"glue:UpdatePartition on resource: {prefix}:catalog"), (
        f"a caller holding DeletePartition and DeleteColumnStatisticsForPartition was answered "
        f"{code!r}, denying {clause!r}")

    held = glue.get_column_statistics_for_partition(
        DatabaseName=db, TableName=table, PartitionValues=_DAY, ColumnNames=["amount"])
    doubles = [c["StatisticsData"]["DoubleColumnStatisticsData"]
               for c in held["ColumnStatisticsList"]]
    assert [(d["MinimumValue"], d["MaximumValue"], d["NumberOfDistinctValues"])
            for d in doubles] == [(0.5, 99.5, 12)], (
        f"after the refused delete the amount statistics read {doubles!r}")

    _after_propagation(lambda: delete_stats(wider))

    after = glue.get_column_statistics_for_partition(
        DatabaseName=db, TableName=table, PartitionValues=_DAY, ColumnNames=["amount"])
    assert after["ColumnStatisticsList"] == [], (
        f"statistics remain after the permitted delete: {after['ColumnStatisticsList']!r}")
    errored = [e["ColumnName"] for e in after["Errors"]]
    assert errored == ["amount"], f"the read reports errors for {errored!r}, expected amount"
    kept = glue.get_partition(DatabaseName=db, TableName=table, PartitionValues=_DAY)["Partition"]
    assert kept["Values"] == _DAY, "deleting partition statistics removed the partition"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
