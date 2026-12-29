"""engine-version-override-on-spark-workgroup-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "engine-version-override-on-spark-workgroup-rejected"
GROUP = "engine-version"
SERVICES = ["athena"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SQL_ENGINE = "Athena engine version 3"
_SPARK_ENGINE = "PySpark engine version 3"
_TERMINAL = ("SUCCEEDED", "FAILED", "CANCELLED")
_QID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, but it was accepted: {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _finish(ctx, athena, qid: str) -> dict:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, min(180.0, left - 60.0))
    while True:
        execution = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]
        if execution["Status"]["State"] in _TERMINAL:
            return execution
        if time.monotonic() > deadline:
            raise AssertionError(f"query stayed {execution['Status']['State']!r} past its deadline")
        time.sleep(1)


def _create_spark_workgroup(athena, name: str, role_arn: str, output: str) -> None:
    """Create the Spark workgroup, retrying while the new execution role is not yet usable."""
    for attempt in range(8):
        try:
            athena.create_work_group(
                Name=name,
                Configuration={
                    "EngineVersion": {"SelectedEngineVersion": _SPARK_ENGINE},
                    "ExecutionRole": role_arn,
                    "ResultConfiguration": {"OutputLocation": output},
                },
                Tags=_TAG,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRequestException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartQueryExecution's per-query EngineVersion override is refused in an Apache Spark
    workgroup, while the same override in a SQL workgroup runs the query on that engine.
    """
    athena = ctx.client("athena")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-spark-ev-").lower()
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})

    role = ctx.unique_name("sim2real-spark-ev-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "athena.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    arn_form = rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role)}"
    assert re.fullmatch(arn_form, role_arn), f"CreateRole returned Arn {role_arn!r}"
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="results", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="results"), "NoSuchEntity"
    ))

    sql_wg = ctx.unique_name("sim2real-spark-ev-sql-")
    athena.create_work_group(
        Name=sql_wg,
        Configuration={"ManagedQueryResultsConfiguration": {"Enabled": True}},
        Tags=_TAG,
    )
    ctx.on_cleanup(
        lambda w=sql_wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )

    spark_wg = ctx.unique_name("sim2real-spark-ev-pys-")
    _create_spark_workgroup(athena, spark_wg, role_arn, f"s3://{bucket}/spark/")
    ctx.on_cleanup(
        lambda w=spark_wg: athena.delete_work_group(WorkGroup=w, RecursiveDeleteOption=True)
    )
    engine = athena.get_work_group(WorkGroup=spark_wg)["WorkGroup"]["Configuration"][
        "EngineVersion"
    ]
    assert re.fullmatch(r"PySpark engine version \d+", engine["EffectiveEngineVersion"]), (
        f"the Spark workgroup reports engine {engine!r}"
    )

    qid = athena.start_query_execution(
        QueryString="SELECT 3 AS n", WorkGroup=sql_wg, EngineVersion=_SQL_ENGINE
    )["QueryExecutionId"]
    assert _QID.fullmatch(qid), f"StartQueryExecution returned QueryExecutionId {qid!r}"
    control = _finish(ctx, athena, qid)
    assert control["Status"]["State"] == "SUCCEEDED", (
        f"the override in a SQL workgroup ended {control['Status']!r}"
    )
    effective = control["EngineVersion"]["EffectiveEngineVersion"]
    assert re.fullmatch(r"Athena engine version \d+", effective), (
        f"the SQL query ran on {control['EngineVersion']!r}"
    )

    got = _refusal(lambda: athena.start_query_execution(
        QueryString="SELECT 3 AS n", WorkGroup=spark_wg, EngineVersion=_SQL_ENGINE
    ))
    assert got == ("InvalidRequestException", "EngineVersion is not supported for this workgroup."), (
        f"an EngineVersion override in a Spark workgroup returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
