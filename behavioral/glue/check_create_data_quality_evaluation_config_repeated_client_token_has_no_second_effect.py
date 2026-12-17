"""create-data-quality-evaluation-config-repeated-client-token-has-no-second-effect."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-data-quality-evaluation-config-repeated-client-token-has-no-second-effect"
GROUP = "idempotency"
SERVICES = ["glue"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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


def _create_when_role_usable(glue, request: dict) -> dict:
    """The first create, retried while a just-created role has not propagated to Glue."""
    delay = 2.0
    for attempt in range(8):
        try:
            return glue.create_data_quality_evaluation_config(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidInputException" and "role" in err.get("Message", "").lower()
            if not propagating or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _named(glue, name: str) -> list[dict]:
    """Every TABLE-level evaluation configuration listed under ``name``."""
    found: list[dict] = []
    request: dict = {"Level": "TABLE", "MaxResults": 50}
    for _ in range(20):
        page = glue.list_data_quality_evaluation_configs(**request)
        found.extend(c for c in page.get("DataQualityEvaluationConfigs", []) if c["Name"] == name)
        token = page.get("NextToken")
        if not token:
            return found
        request = {"Level": "TABLE", "MaxResults": 50, "NextToken": token}
    raise AssertionError("ListDataQualityEvaluationConfigs still paging after 20 pages")


@tags("axis:happy-path", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Repeating CreateDataQualityEvaluationConfig with its ClientToken and identical parameters
    answers as the first call did and leaves one unchanged configuration, while the token reused
    with another schedule is refused and the schedule stays.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-dq-idem-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    db = ctx.unique_name("sim2real_dq_idem_db_")
    tbl = ctx.unique_name("sim2real_dq_idem_tbl_")
    role_name = ctx.unique_name("sim2real-dq-idem-role-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetDatabase"],
         "Resource": [f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                      f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{db}",
                      f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{db}/{tbl}"]},
    ]})
    iam.put_role_policy(RoleName=role_name, PolicyName="dq-read", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="dq-read"), "NoSuchEntity"))

    glue.create_database(DatabaseInput={"Name": db}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": tbl, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}],
            "Location": f"s3://{bucket}/{tbl}/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=tbl),
                             "EntityNotFoundException"))

    name = ctx.unique_name("sim2real-dq-idem-cfg-")
    request = {
        "Name": name, "Level": "TABLE",
        "DataSource": {"GlueTables": {"CatalogId": ctx.account, "DatabaseName": db,
                                      "TableNamePattern": tbl}},
        "ManagedRulesetName": "SIMPLE", "Triggers": ["SCHEDULE"],
        "ScheduleExpression": "cron(15 3 1 1 ? *)", "Role": role_arn,
        "NumberOfWorkers": 2, "Timeout": 30,
        "ClientToken": ctx.unique_name("tok"),
    }
    first = _create_when_role_usable(glue, request)
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_evaluation_config(Name=name),
                             "EntityNotFoundException"))
    before = glue.get_data_quality_evaluation_config(Name=name)

    again = glue.create_data_quality_evaluation_config(**request)
    assert (again["Name"], again.get("EvaluationRunMode")) == (first["Name"], first.get("EvaluationRunMode")), (
        f"the repeated create answered {again!r}, the first {first!r}"
    )
    after = glue.get_data_quality_evaluation_config(Name=name)
    for field in ("CreatedOn", "LastModifiedOn", "ScheduleExpression", "Role", "NumberOfWorkers"):
        assert after.get(field) == before.get(field), (
            f"the repeated create changed {field}: {before.get(field)!r} -> {after.get(field)!r}"
        )
    listed = _named(glue, name)
    assert len(listed) == 1, f"{len(listed)} configurations are listed under the one name"

    changed = dict(request, ScheduleExpression="cron(45 3 1 1 ? *)")
    code, message = _refusal(lambda: glue.create_data_quality_evaluation_config(**changed))
    assert code == "IdempotentParameterMismatchException", (
        f"the token reused with another schedule was answered {code!r}"
    )
    assert (message.startswith("Data quality evaluation configuration ")
            and " was created with client token " in message
            and message.endswith(" and different parameters")), (
        f"the token reused with another schedule was refused with the message {message!r}"
    )
    final = glue.get_data_quality_evaluation_config(Name=name)
    assert final.get("ScheduleExpression") == request["ScheduleExpression"], (
        f"the refused request moved the schedule to {final.get('ScheduleExpression')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
