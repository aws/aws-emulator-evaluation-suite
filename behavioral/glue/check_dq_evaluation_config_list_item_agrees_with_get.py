"""dq-evaluation-config-list-item-agrees-with-get."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dq-evaluation-config-list-item-agrees-with-get"
GROUP = "relation"
SERVICES = ["glue"]

_SHARED_FIELDS = (
    "CreatedOn", "DataSource", "EvaluationRunMode", "LastModifiedOn", "Level",
    "ManagedRulesetName", "Name", "PauseRuns", "RulesetName",
)
# Once a year, so nothing is evaluated while the configuration exists; runs are paused as well.
_YEARLY = "cron(15 3 1 1 ? *)"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where only the named not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _evaluation_role(ctx, iam, bucket: str, db: str, table: str) -> str:
    """A Glue-trusted role holding the documented evaluation permissions on this check's table."""
    name = ctx.unique_name("sim2real-dqrel-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    catalog = f"arn:aws:glue:{ctx.region}:{ctx.account}"
    glue_resources = [f"{catalog}:catalog", f"{catalog}:database/{db}",
                      f"{catalog}:table/{db}/{table}"]
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow",
         "Action": ["glue:GetCatalog", "glue:GetDatabase", "glue:GetTable",
                    "glue:SearchTables", "glue:GetPartitions"],
         "Resource": glue_resources},
        {"Effect": "Allow",
         "Action": ["glue:GetDataQualityRuleset", "glue:CreateDataQualityRuleset",
                    "glue:StartDataQualityRulesetEvaluationRun", "glue:PublishDataQuality"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": arn},
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow",
         "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws-glue/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="dq-evaluate", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="dq-evaluate"), "NoSuchEntity"))
    return arn


def _create_config(glue, **kwargs) -> None:
    """CreateDataQualityEvaluationConfig, retried while the new role is not yet usable."""
    delay = 1.0
    for attempt in range(8):
        try:
            glue.create_data_quality_evaluation_config(**kwargs)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("InvalidInputException", "AccessDeniedException") or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)


def _listed(glue, name: str):
    """The TABLE-level list item named ``name``, walking every page, or None."""
    kwargs: dict = {"Level": "TABLE"}
    while True:
        page = glue.list_data_quality_evaluation_configs(**kwargs)
        for item in page["DataQualityEvaluationConfigs"]:
            if item["Name"] == name:
                return item
        token = page.get("NextToken")
        if not token:
            return None
        kwargs["NextToken"] = token


def _delete_config(glue, name: str) -> None:
    glue.delete_data_quality_evaluation_config(Name=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            glue.get_data_quality_evaluation_config(Name=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "EntityNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("the evaluation configuration still reads back after its delete")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A paused, updated evaluation configuration reads the same through its list item and its Get:
    the shared fields, timestamps included, agree, so both views serve one stored record.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-dqrel-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    db = ctx.unique_name("sim2real_dqrel_db_")
    table = "shipments"
    role_arn = _evaluation_role(ctx, iam, bucket, db, table)

    glue.create_database(DatabaseInput={"Name": db, "Description": "evaluation relation"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    glue.create_table(DatabaseName=db, TableInput={
        "Name": table, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "shipment_id", "Type": "string"},
                        {"Name": "weight_kg", "Type": "double"}],
            "Location": f"s3://{bucket}/{table}/",
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary":
                          "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe"},
        },
    })
    ctx.on_cleanup(_teardown(lambda: glue.delete_table(DatabaseName=db, Name=table),
                             "EntityNotFoundException"))

    cfg = ctx.unique_name("sim2real-dqrel-cfg-")
    source = {"GlueTables": {"CatalogId": ctx.account, "DatabaseName": db,
                             "TableNamePattern": table}}
    _create_config(
        glue, Name=cfg, Level="TABLE", DataSource=source, ManagedRulesetName="ADVANCED",
        Triggers=["SCHEDULE"], ScheduleExpression=_YEARLY, Role=role_arn,
        NumberOfWorkers=2, Timeout=15, Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: _delete_config(glue, cfg), "EntityNotFoundException"))

    glue.update_data_quality_evaluation_config(Name=cfg, PauseRuns=True)

    got = glue.get_data_quality_evaluation_config(Name=cfg)
    assert got.get("PauseRuns") is True, f"Get after pausing shows PauseRuns={got.get('PauseRuns')!r}"
    assert got.get("ManagedRulesetName") == "ADVANCED", (
        f"Get shows ManagedRulesetName={got.get('ManagedRulesetName')!r}, expected 'ADVANCED'"
    )
    assert got.get("DataSource") == source, f"Get shows DataSource={got.get('DataSource')!r}"
    assert got.get("Name") == cfg, f"Get shows Name={got.get('Name')!r}, expected {cfg!r}"
    assert got.get("Level") == "TABLE", f"Get shows Level={got.get('Level')!r}, expected 'TABLE'"
    assert got.get("EvaluationRunMode") == "EVALUATION_CONFIG", (
        f"Get shows EvaluationRunMode={got.get('EvaluationRunMode')!r}, expected 'EVALUATION_CONFIG'"
    )
    # A configuration evaluated with a built-in ruleset names no custom one.
    assert "RulesetName" not in got, f"Get shows RulesetName={got.get('RulesetName')!r}"
    for stamp in ("CreatedOn", "LastModifiedOn"):
        assert got.get(stamp) is not None, f"Get omits {stamp}: {got!r}"

    deadline = time.monotonic() + 60
    item = _listed(glue, cfg)
    while item is None or item.get("PauseRuns") is not True:
        assert time.monotonic() < deadline, (
            f"the TABLE-level listing never showed the paused configuration; last item {item!r}"
        )
        time.sleep(2)
        item = _listed(glue, cfg)

    disagree = {f: (item.get(f), got.get(f)) for f in _SHARED_FIELDS if item.get(f) != got.get(f)}
    assert not disagree, f"list item and Get disagree as (list, get): {disagree!r}"
    assert item["LastModifiedOn"] >= item["CreatedOn"], (
        f"the listed LastModifiedOn {item['LastModifiedOn']!r} precedes CreatedOn "
        f"{item['CreatedOn']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
