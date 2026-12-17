"""update-ml-transform-merges-find-matches-parameters."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-ml-transform-merges-find-matches-parameters"
GROUP = "ml-transforms"
SERVICES = ["glue", "iam"]

_MANAGED_GLUE_ROLE = "arn:aws:iam::aws:policy/service-role/AWSGlueServiceRole"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _assumable_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-fmmerge-")[:64]
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=policy,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_MANAGED_GLUE_ROLE)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_MANAGED_GLUE_ROLE), "NoSuchEntity"))
    return arn


def _visits_table(ctx, glue):
    database = ctx.unique_name("sim2real_behav_fmmerge_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    glue.create_table(DatabaseName=database, TableInput={
        "Name": "visits",
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "visit_id", "Type": "string"}, {"Name": "patient", "Type": "string"},
                        {"Name": "clinic", "Type": "string"}],
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=database, Name="visits"),
                             "EntityNotFoundException"))
    return database


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control",
      "depends:aws-managed-policy:AWSGlueServiceRole")
def run(ctx) -> None:
    """UpdateMLTransform merges sent FindMatchesParameters into the stored ones (omitted members, the
    primary key among them, keep their values), the unlabelled transform stays Status NOT_READY, and
    a different primary key column is refused, leaving the stored parameters as they were.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_UpdateMLTransform.html
    """
    glue, iam = ctx.client("glue"), ctx.client("iam")
    role_arn = _assumable_role(ctx, iam)
    database = _visits_table(ctx, glue)

    created = {
        "Name": ctx.unique_name("sim2real-behav-fmmerge-"),
        "InputRecordTables": [{"DatabaseName": database, "TableName": "visits"}],
        "Parameters": {"TransformType": "FIND_MATCHES",
                       "FindMatchesParameters": {"PrimaryKeyColumnName": "visit_id",
                                                 "AccuracyCostTradeoff": 0.25}},
        "Role": role_arn,
        "GlueVersion": "2.0",
        "MaxCapacity": 2.0,
        "Tags": {"sim2real": CHECK},
    }
    for attempt in range(10):
        try:
            transform_id = glue.create_ml_transform(**created)["TransformId"]
            break
        except ClientError as exc:
            # Glue may refuse a role created moments ago until IAM serves it.
            if attempt == 9 or exc.response["Error"]["Code"] not in (
                    "AccessDeniedException", "InvalidInputException"):
                raise
            time.sleep(min(2 ** attempt, 15))
    assert isinstance(transform_id, str) and re.fullmatch(r"tfm-[0-9a-f]{40}", transform_id), (
        f"CreateMLTransform returned a TransformId of {len(str(transform_id))} characters, not tfm- and 40 hex digits"
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_ml_transform(TransformId=transform_id),
                             "EntityNotFoundException"))

    answer = glue.update_ml_transform(TransformId=transform_id, Parameters={
        "TransformType": "FIND_MATCHES",
        "FindMatchesParameters": {"PrecisionRecallTradeoff": 0.75, "AccuracyCostTradeoff": 0.5}})
    assert answer["TransformId"] == transform_id, (
        f"UpdateMLTransform answered for another transform (same id: {answer['TransformId'] == transform_id})"
    )
    merged = glue.get_ml_transform(TransformId=transform_id)["Parameters"]
    assert merged == {"TransformType": "FIND_MATCHES", "FindMatchesParameters": {
        "PrimaryKeyColumnName": "visit_id", "PrecisionRecallTradeoff": 0.75,
        "AccuracyCostTradeoff": 0.5}}, f"after the first update the transform stores {merged!r}"

    glue.update_ml_transform(TransformId=transform_id, Parameters={"TransformType": "FIND_MATCHES"})
    kept = glue.get_ml_transform(TransformId=transform_id)
    assert kept["Parameters"] == merged, (
        f"an update with no FindMatchesParameters changed them to {kept['Parameters']!r}"
    )
    assert kept["Status"] == "NOT_READY", f"the unlabelled transform reads Status {kept['Status']!r}"

    try:
        moved = glue.update_ml_transform(TransformId=transform_id, Parameters={
            "TransformType": "FIND_MATCHES", "FindMatchesParameters": {"PrimaryKeyColumnName": "patient"}})
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"naming another primary key column was accepted: {moved!r}")
    assert got == ("InvalidInputException", "Cannot change primary key column name"), (
        f"naming another primary key column was refused with {got!r}"
    )
    after = glue.get_ml_transform(TransformId=transform_id)["Parameters"]
    assert after == merged, f"the refused key change left Parameters {after!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
