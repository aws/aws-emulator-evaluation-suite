"""orc-serializer-output-reads-back-typed-through-athena."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "orc-serializer-output-reads-back-typed-through-athena"
GROUP = "format-conversion"
SERVICES = ["athena", "firehose", "glue", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_budget(ctx, cap_s: float) -> float:
    """A wait bounded by ``cap_s`` and by what the runner leaves this check, minus headroom."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 45.0))


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-fhorc-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _empty_and_delete() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(_empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})
    return name


def _make_role(ctx, iam, bucket: str, database: str, table: str) -> str:
    """A role Firehose assumes to write the bucket and read the one Glue table's schema."""
    name = ctx.unique_name("sim2real-xsvc-fhorc-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "firehose.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }
        ],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    partition = arn.split(":")[1]
    catalog = f"arn:{partition}:glue:{ctx.region}:{ctx.account}"
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:AbortMultipartUpload",
                    "s3:GetBucketLocation",
                    "s3:GetObject",
                    "s3:ListBucket",
                    "s3:ListBucketMultipartUploads",
                    "s3:PutObject",
                ],
                "Resource": [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions"],
                "Resource": [
                    f"{catalog}:catalog",
                    f"{catalog}:database/{database}",
                    f"{catalog}:table/{database}/{table}",
                ],
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="delivery", PolicyDocument=json.dumps(access))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="delivery"), "NoSuchEntity")
    )
    return arn


def _make_table(ctx, glue, bucket: str) -> tuple[str, str]:
    """A Glue database holding one ORC table of typed columns over data/."""
    database = ctx.unique_name("sim2real_xsvc_fhorc_").replace("-", "_")
    glue.create_database(DatabaseInput={"Name": database})
    ctx.on_cleanup(
        _teardown(lambda: glue.delete_database(Name=database), "EntityNotFoundException")
    )
    table = "ledger"
    glue.create_table(
        DatabaseName=database,
        TableInput={
            "Name": table,
            "TableType": "EXTERNAL_TABLE",
            "Parameters": {"classification": "orc"},
            "StorageDescriptor": {
                "Columns": [
                    {"Name": "id", "Type": "int"},
                    {"Name": "label", "Type": "string"},
                    {"Name": "score", "Type": "double"},
                    {"Name": "flagged", "Type": "boolean"},
                ],
                "Location": f"s3://{bucket}/data/",
                "InputFormat": "org.apache.hadoop.hive.ql.io.orc.OrcInputFormat",
                "OutputFormat": "org.apache.hadoop.hive.ql.io.orc.OrcOutputFormat",
                "SerdeInfo": {"SerializationLibrary": "org.apache.hadoop.hive.ql.io.orc.OrcSerde"},
            },
        },
    )
    return database, table


def _make_workgroup(ctx, athena, bucket: str) -> str:
    name = ctx.unique_name("sim2real-xsvc-fhorc-")
    athena.create_work_group(
        Name=name,
        Configuration={
            "ResultConfiguration": {"OutputLocation": f"s3://{bucket}/athena/"},
            "EnforceWorkGroupConfiguration": True,
        },
        Tags=[_TAG],
    )
    ctx.on_cleanup(
        _teardown(lambda: athena.delete_work_group(WorkGroup=name, RecursiveDeleteOption=True))
    )
    return name


def _destination(role: str, bucket_arn: str, database: str, table: str, region: str) -> dict:
    return {
        "RoleARN": role,
        "BucketARN": bucket_arn,
        "Prefix": "data/",
        "ErrorOutputPrefix": "failed/!{firehose:error-output-type}/",
        "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
        "CompressionFormat": "UNCOMPRESSED",
        "DataFormatConversionConfiguration": {
            "Enabled": True,
            "SchemaConfiguration": {
                "RoleARN": role,
                "DatabaseName": database,
                "TableName": table,
                "Region": region,
                "VersionId": "LATEST",
            },
            "InputFormatConfiguration": {"Deserializer": {"OpenXJsonSerDe": {}}},
            "OutputFormatConfiguration": {"Serializer": {"OrcSerDe": {"Compression": "ZLIB"}}},
        },
    }


def _delete_stream(firehose, name: str, budget_s: float = 50.0) -> None:
    """Delete the stream and wait, up to ``budget_s``, until Firehose no longer describes it."""
    try:
        firehose.delete_delivery_stream(DeliveryStreamName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            firehose.describe_delivery_stream(DeliveryStreamName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"delivery stream still described {budget_s:.0f} s after its delete")


def _create_with_role_retry(firehose, **kwargs) -> None:
    """CreateDeliveryStream, retried only while the new role is not yet assumable."""
    delay = 2.0
    for attempt in range(10):
        try:
            firehose.create_delivery_stream(**kwargs)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidArgumentException" and "assume" in err.get(
                "Message", ""
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _wait_active(ctx, firehose, name: str) -> dict:
    deadline = time.monotonic() + _wait_budget(ctx, 240)
    while True:
        desc = firehose.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        status = desc["DeliveryStreamStatus"]
        if status == "ACTIVE":
            return desc
        assert status == "CREATING", f"stream reached {status!r} instead of ACTIVE"
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still {status!r} when the wait ran out")
        time.sleep(2)


def _delivered_keys(ctx, s3, bucket: str, prefix: str) -> list[str]:
    """Keys under ``prefix`` once the buffer interval has flushed at least one object."""
    deadline = time.monotonic() + _wait_budget(ctx, 420)
    while True:
        keys = [
            o["Key"]
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix)
            for o in page.get("Contents", [])
            if o["Size"] > 0
        ]
        if keys:
            return sorted(keys)
        if time.monotonic() > deadline:
            failed = [
                o["Key"]
                for page in s3.get_paginator("list_objects_v2").paginate(
                    Bucket=bucket, Prefix="failed/"
                )
                for o in page.get("Contents", [])
            ]
            raise AssertionError(
                f"nothing delivered under {prefix!r}; {len(failed)} object(s) under failed/: "
                f"{failed[:3]!r}"
            )
        time.sleep(2)


def _query(ctx, athena, workgroup: str, database: str, sql: str) -> list[list[str | None]]:
    qid = athena.start_query_execution(
        QueryString=sql, QueryExecutionContext={"Database": database}, WorkGroup=workgroup
    )["QueryExecutionId"]
    deadline = time.monotonic() + _wait_budget(ctx, 120)
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        if status["State"] == "SUCCEEDED":
            break
        assert status["State"] in ("QUEUED", "RUNNING"), (
            f"query ended {status['State']!r}: {status.get('StateChangeReason')!r}"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"query still {status['State']!r} when the wait ran out")
        time.sleep(1)
    rows = athena.get_query_results(QueryExecutionId=qid)["ResultSet"]["Rows"]
    return [[cell.get("VarCharValue") for cell in row["Data"]] for row in rows[1:]]


# timing:real-time — buffer: 60 s https://docs.aws.amazon.com/firehose/latest/dev/buffering-hints.html
@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """With the ORC serializer, Firehose converts JSON records against a Glue schema into ORC files
    in S3, and Athena reads the int, string, double and boolean columns back with their values.
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    glue = ctx.client("glue")
    athena = ctx.client("athena")
    firehose = ctx.client("firehose")

    bucket = _make_bucket(ctx, s3)
    database, table = _make_table(ctx, glue, bucket)
    role = _make_role(ctx, iam, bucket, database, table)
    workgroup = _make_workgroup(ctx, athena, bucket)
    partition = role.split(":")[1]

    stream = ctx.unique_name("sim2real-xsvc-fhorc-")
    ctx.on_cleanup(lambda: _delete_stream(firehose, stream))
    _create_with_role_retry(
        firehose,
        DeliveryStreamName=stream,
        DeliveryStreamType="DirectPut",
        ExtendedS3DestinationConfiguration=_destination(
            role, f"arn:{partition}:s3:::{bucket}", database, table, ctx.region
        ),
        Tags=[_TAG],
    )
    desc = _wait_active(ctx, firehose, stream)
    serializer = desc["Destinations"][0]["ExtendedS3DestinationDescription"][
        "DataFormatConversionConfiguration"
    ]["OutputFormatConfiguration"]["Serializer"]
    assert serializer == {"OrcSerDe": {"Compression": "ZLIB"}}, (
        f"stream reports serializer {serializer!r}, expected ORC with ZLIB"
    )

    records = [
        {"id": 7, "label": ctx.unique_name("o-"), "score": 2.5, "flagged": True},
        {"id": 8, "label": ctx.unique_name("o-"), "score": -0.125, "flagged": False},
    ]
    put = firehose.put_record_batch(
        DeliveryStreamName=stream,
        Records=[{"Data": (json.dumps(r) + "\n").encode()} for r in records],
    )
    assert put["FailedPutCount"] == 0, f"PutRecordBatch failed entries: {put['RequestResponses']!r}"

    keys = _delivered_keys(ctx, s3, bucket, "data/")
    body = s3.get_object(Bucket=bucket, Key=keys[0])["Body"].read()
    assert body[:3] == b"ORC", f"delivered object does not open with the ORC magic: {body[:3]!r}"

    expected = [
        [str(r["id"]), r["label"], repr(r["score"]), str(r["flagged"]).lower()] for r in records
    ]
    rows: list = []
    sql = f'SELECT id, label, score, flagged FROM "{table}" ORDER BY id'
    for _ in range(6):
        rows = _query(ctx, athena, workgroup, database, sql)
        if len(rows) >= len(expected):
            break
        time.sleep(10)  # poll-interval: a second buffer flush may still be landing its object
    assert rows == expected, f"Athena read {rows!r} from the ORC files, expected {expected!r}"

    _delete_stream(firehose, stream, budget_s=_wait_budget(ctx, 240))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
