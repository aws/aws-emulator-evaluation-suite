"""data-quality-evaluation-config-reads-back-ruleset-window-and-run-options."""
from __future__ import annotations

import datetime
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'data-quality-evaluation-config-reads-back-ruleset-window-and-run-options'
GROUP = 'data-quality'
SERVICES = ['glue']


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


def _table(glue, db: str, name: str, location: str) -> None:
    glue.create_table(DatabaseName=db, TableInput={
        "Name": name, "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}],
            "Location": location,
            "InputFormat": "org.apache.hadoop.mapred.TextInputFormat",
            "OutputFormat": "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat",
            "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.serde2.lazy.LazySimpleSerDe",
                          "Parameters": {"field.delim": ","}},
        },
    })


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A table-level evaluation configuration built on a custom ruleset reads back its ruleset,
    schedule window, run options and reference data source exactly as they were created.
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-gluedqe-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    db = ctx.unique_name("sim2real_gluedqe_db_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": db})
    ctx.on_cleanup(_teardown(lambda: glue.delete_database(Name=db), "EntityNotFoundException"))
    primary, reference = "stock_levels", "sku_catalog"
    for tbl in (primary, reference):
        _table(glue, db, tbl, f"s3://{bucket}/{tbl}/")
        ctx.on_cleanup(_teardown(lambda t=tbl: glue.delete_table(DatabaseName=db, Name=t),
                                 "EntityNotFoundException"))

    role = ctx.unique_name("sim2real-gluedqe-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        "the created role's ARN does not name the role in this account"
    )
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
         "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]},
        {"Effect": "Allow", "Action": ["glue:GetTable", "glue:GetDatabase",
                                       "glue:GetDataQualityRuleset"],
         "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="dq-eval", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="dq-eval"),
                             "NoSuchEntity"))

    ruleset = ctx.unique_name("sim2real-gluedqe-rules-")
    glue.create_data_quality_ruleset(
        Name=ruleset,
        Ruleset='Rules = [ RowCount > 0, ReferentialIntegrity "sku" "catalog.sku" = 1.0 ]',
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_ruleset(Name=ruleset),
                             "EntityNotFoundException"))

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    start_at = now + datetime.timedelta(days=400)
    end_at = start_at + datetime.timedelta(days=30)
    run_options = {
        "CloudWatchMetricsEnabled": False,
        "ResultsS3Prefix": f"s3://{bucket}/results/",
        "CompositeRuleEvaluationMethod": "ROW",
    }
    extra = {"catalog": {"GlueTable": {"DatabaseName": db, "TableName": reference}}}
    source = {"GlueTables": {"CatalogId": ctx.account, "DatabaseName": db,
                             "TableNamePattern": primary}}
    name = ctx.unique_name("sim2real-gluedqe-cfg-")
    request = dict(
        Name=name, Level="TABLE", DataSource=source, RulesetName=ruleset,
        Triggers=["SCHEDULE"], ScheduleExpression="cron(15 3 1 * ? *)",
        StartAt=start_at, EndAt=end_at, Role=role_arn, NumberOfWorkers=2, Timeout=20,
        AdditionalRunOptions=run_options, AdditionalDataSources=extra,
        Tags={"sim2real": CHECK},
    )
    # Glue assumes the new role and uses its inline policy at create time; IAM exposes no signal
    # for when either has propagated.
    for attempt in range(9):
        try:
            glue.create_data_quality_evaluation_config(**request)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            text = exc.response["Error"].get("Message", "")
            propagating = ((code == "InvalidInputException" and "Unable to assume role" in text)
                           or (code == "AccessDeniedException" and role in text))
            if not propagating or attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: glue.delete_data_quality_evaluation_config(Name=name),
                             "EntityNotFoundException"))

    got = glue.get_data_quality_evaluation_config(Name=name)
    expected = {
        "Name": name, "Level": "TABLE", "DataSource": source, "RulesetName": ruleset,
        "Triggers": ["SCHEDULE"], "ScheduleExpression": "cron(15 3 1 * ? *)",
        "Role": role_arn, "NumberOfWorkers": 2, "Timeout": 20,
        "AdditionalDataSources": extra,
    }
    for member, value in expected.items():
        assert got.get(member) == value, f"{member} read back as {got.get(member)!r}, set {value!r}"
    assert got.get("StartAt") == start_at, f"StartAt read back as {got.get('StartAt')!r}"
    assert got.get("EndAt") == end_at, f"EndAt read back as {got.get('EndAt')!r}"
    opts = got.get("AdditionalRunOptions") or {}
    for member, value in run_options.items():
        assert opts.get(member) == value, (
            f"AdditionalRunOptions.{member} read back as {opts.get(member)!r}, set {value!r}"
        )
    assert "ManagedRulesetName" not in got, (
        f"a configuration built on a custom ruleset also reports managed ruleset "
        f"{got.get('ManagedRulesetName')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
