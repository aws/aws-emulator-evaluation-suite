"""format-conversion-enabled-omitted-writes-parquet-objects."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "format-conversion-enabled-omitted-writes-parquet-objects"
GROUP = "format-conversion"
SERVICES = ["firehose"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _gone_on(undo, *not_found):
    """A teardown that runs ``undo``; only the named not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _own_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhdef-").lower()
    args = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**args)

    def empty_then_delete():
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_gone_on(empty_then_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    return bucket


def _delivery_role(ctx, bucket, database, table):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-fhdef-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "firehose.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_TAG])["Role"]["Arn"]
    ctx.on_cleanup(_gone_on(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:GetObject", "s3:GetBucketLocation", "s3:ListBucket",
                       "s3:AbortMultipartUpload", "s3:ListBucketMultipartUploads"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    access["Statement"].append({
        "Effect": "Allow",
        "Action": ["glue:GetTable", "glue:GetTableVersion", "glue:GetTableVersions"],
        "Resource": [f"arn:aws:glue:{ctx.region}:{ctx.account}:catalog",
                     f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{database}",
                     f"arn:aws:glue:{ctx.region}:{ctx.account}:table/{database}/{table}"],
    })
    iam.put_role_policy(RoleName=name, PolicyName="deliver-to-own-bucket",
                        PolicyDocument=json.dumps(access))
    ctx.on_cleanup(_gone_on(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="deliver-to-own-bucket"),
        "NoSuchEntity"))
    return arn


def _wait_gone(fh, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = fh.describe_delivery_stream(
                DeliveryStreamName=name)["DeliveryStreamDescription"]["DeliveryStreamStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"stream still present in status {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_stream(fh, name, budget_s):
    try:
        fh.delete_delivery_stream(DeliveryStreamName=name, AllowForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_gone(fh, name, budget_s)


def _create_when_role_usable(fh, request):
    """CreateDeliveryStream, retried a bounded number of times while the new role propagates."""
    for attempt in range(8):
        try:
            return fh.create_delivery_stream(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            message = err["Message"].lower()
            propagating = (err["Code"] == "InvalidArgumentException"
                           and ("assume role" in message
                                or "security token included in the request is invalid" in message))
            if not propagating or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _wait_active(fh, name, budget_s):
    deadline = time.monotonic() + budget_s
    while True:
        desc = fh.describe_delivery_stream(DeliveryStreamName=name)["DeliveryStreamDescription"]
        if desc["DeliveryStreamStatus"] == "ACTIVE":
            return desc
        if desc["DeliveryStreamStatus"] == "CREATING_FAILED":
            raise AssertionError(f"stream creation failed: {desc.get('FailureDescription')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stream stayed {desc['DeliveryStreamStatus']!r} for {budget_s}s, never ACTIVE")
        time.sleep(2)


def _first_object(s3, bucket, prefix, budget_s):
    """The bytes of the first object delivered under ``prefix``, polled until one lands."""
    deadline = time.monotonic() + budget_s
    while True:
        listed = s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])
        if listed:
            return s3.get_object(Bucket=bucket, Key=listed[0]["Key"])["Body"].read()
        if time.monotonic() > deadline:
            raise AssertionError(f"nothing was delivered under {prefix!r} within {budget_s}s")
        time.sleep(2)


def _schema_table(ctx, bucket):
    """A Glue database and table whose columns the conversion reads."""
    glue = ctx.client("glue")
    database = ctx.unique_name("sim2real_fhdef_db_").replace("-", "_").lower()
    glue.create_database(DatabaseInput={"Name": database}, Tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_on(lambda: glue.delete_database(Name=database), "EntityNotFoundException"))
    table = "orders"
    glue.create_table(DatabaseName=database, TableInput={
        "Name": table,
        "TableType": "EXTERNAL_TABLE",
        "StorageDescriptor": {
            "Columns": [{"Name": "sku", "Type": "string"}, {"Name": "qty", "Type": "int"}],
            "Location": f"s3://{bucket}/converted/",
        },
    })
    ctx.on_cleanup(_gone_on(lambda: glue.delete_table(DatabaseName=database, Name=table),
                            "EntityNotFoundException"))
    return database, table


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A DataFormatConversionConfiguration that omits Enabled is on: the stream reports Enabled true
    and writes a JSON record to S3 as Parquet, while its Enabled-false twin writes the JSON as sent.
    """
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise RequiredToolMissing(["pyarrow"], what="python module") from exc
    fh = ctx.client("firehose")
    s3 = ctx.client("s3")
    bucket = _own_bucket(ctx)
    database, table = _schema_table(ctx, bucket)
    role_arn = _delivery_role(ctx, bucket, database, table)
    conversion = {
        "SchemaConfiguration": {"RoleARN": role_arn, "DatabaseName": database,
                                "TableName": table, "Region": ctx.region, "VersionId": "LATEST"},
        "InputFormatConfiguration": {"Deserializer": {"OpenXJsonSerDe": {}}},
        "OutputFormatConfiguration": {"Serializer": {"ParquetSerDe": {}}},
    }

    def request(name, prefix, conv):
        return {
            "DeliveryStreamName": name,
            "DeliveryStreamType": "DirectPut",
            "ExtendedS3DestinationConfiguration": {
                "RoleARN": role_arn,
                "BucketARN": f"arn:aws:s3:::{bucket}",
                "Prefix": prefix,
                "ErrorOutputPrefix": f"failed-{prefix}",
                "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 0},
                "DataFormatConversionConfiguration": conv,
            },
            "Tags": [_TAG],
        }

    implicit = ctx.unique_name("sim2real-fhdef-implicit-")
    ctx.on_cleanup(lambda n=implicit: _delete_stream(fh, n, 50))
    _create_when_role_usable(fh, request(implicit, "implicit/", dict(conversion)))
    disabled = ctx.unique_name("sim2real-fhdef-off-")
    ctx.on_cleanup(lambda n=disabled: _delete_stream(fh, n, 50))
    _create_when_role_usable(fh, request(disabled, "off/", dict(conversion, Enabled=False)))

    on_desc = _wait_active(fh, implicit, 240)
    off_desc = _wait_active(fh, disabled, 240)
    on_conv = on_desc["Destinations"][0]["ExtendedS3DestinationDescription"][
        "DataFormatConversionConfiguration"]
    off_conv = off_desc["Destinations"][0]["ExtendedS3DestinationDescription"][
        "DataFormatConversionConfiguration"]
    assert on_conv["Enabled"] is True, (
        f"a configuration sent without Enabled reads back Enabled={on_conv.get('Enabled')!r}")
    assert off_conv["Enabled"] is False, (
        f"the Enabled=false twin reads back Enabled={off_conv.get('Enabled')!r}")

    record = b'{"sku": "a-1", "qty": 3}'
    fh.put_record(DeliveryStreamName=implicit, Record={"Data": record})
    fh.put_record(DeliveryStreamName=disabled, Record={"Data": record})
    converted = _first_object(s3, bucket, "implicit/", 300)
    raw = _first_object(s3, bucket, "off/", 300)
    assert converted[:4] == b"PAR1" and converted[-4:] == b"PAR1", (
        f"the implicit-Enabled stream did not write Parquet: {len(converted)} bytes, "
        f"head {converted[:8]!r}, tail {converted[-8:]!r}")
    rows = pq.read_table(pa.BufferReader(converted)).to_pylist()
    assert rows == [{"sku": "a-1", "qty": 3}], (
        f"the Parquet object should hold the one record sent as a row, read {rows!r}")
    assert raw == record, f"the Enabled=false twin should write the record as sent, wrote {raw!r}"

    _delete_stream(fh, implicit, 180)
    _delete_stream(fh, disabled, 180)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
