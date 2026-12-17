"""format-conversion-enabled-without-input-format-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "format-conversion-enabled-without-input-format-rejected"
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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it was accepted: {answer!r}")


def _own_bucket(ctx):
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-fhfmt-").lower()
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
    name = ctx.unique_name("sim2real-fhfmt-role-")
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
            "Action": ["s3:PutObject", "s3:GetBucketLocation", "s3:ListBucket",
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
            propagating = (err["Code"] == "InvalidArgumentException"
                           and "assume role" in err["Message"].lower())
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


def _stream_names(fh):
    names, start = [], None
    while True:
        args = {"Limit": 100}
        if start:
            args["ExclusiveStartDeliveryStreamName"] = start
        page = fh.list_delivery_streams(**args)
        names.extend(page["DeliveryStreamNames"])
        if not page["HasMoreDeliveryStreams"] or not page["DeliveryStreamNames"]:
            return names
        start = page["DeliveryStreamNames"][-1]


def _schema_table(ctx, bucket):
    """A Glue database and table whose columns the conversion reads."""
    glue = ctx.client("glue")
    database = ctx.unique_name("sim2real_fhfmt_db_").replace("-", "_").lower()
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With format conversion Enabled, CreateDeliveryStream refuses a configuration that has no
    InputFormatConfiguration and creates nothing; adding the deserializer makes it ACTIVE.
    """
    fh = ctx.client("firehose")
    bucket = _own_bucket(ctx)
    database, table = _schema_table(ctx, bucket)
    role_arn = _delivery_role(ctx, bucket, database, table)

    def request(name, conversion):
        return {
            "DeliveryStreamName": name,
            "DeliveryStreamType": "DirectPut",
            "ExtendedS3DestinationConfiguration": {
                "RoleARN": role_arn,
                "BucketARN": f"arn:aws:s3:::{bucket}",
                "Prefix": "converted/",
                "ErrorOutputPrefix": "failed/",
                "BufferingHints": {"SizeInMBs": 64, "IntervalInSeconds": 60},
                "DataFormatConversionConfiguration": conversion,
            },
            "Tags": [_TAG],
        }

    schema = {"RoleARN": role_arn, "DatabaseName": database, "TableName": table,
              "Region": ctx.region, "VersionId": "LATEST"}
    output = {"Serializer": {"ParquetSerDe": {}}}
    deserializer = {"Deserializer": {"OpenXJsonSerDe": {}}}

    control = ctx.unique_name("sim2real-fhfmt-full-")
    ctx.on_cleanup(lambda n=control: _delete_stream(fh, n, 50))
    _create_when_role_usable(fh, request(control, {
        "Enabled": True, "SchemaConfiguration": schema,
        "InputFormatConfiguration": deserializer, "OutputFormatConfiguration": output}))
    desc = _wait_active(fh, control, 240)
    conv = desc["Destinations"][0]["ExtendedS3DestinationDescription"][
        "DataFormatConversionConfiguration"]
    assert conv["Enabled"] is True, f"control conversion reads Enabled={conv.get('Enabled')!r}"
    assert "OpenXJsonSerDe" in conv["InputFormatConfiguration"]["Deserializer"], (
        f"control deserializer reads {conv['InputFormatConfiguration']!r}")

    refused = ctx.unique_name("sim2real-fhfmt-noin-")
    ctx.on_cleanup(lambda n=refused: _delete_stream(fh, n, 50))
    got = _refusal(lambda: fh.create_delivery_stream(**request(refused, {
        "Enabled": True, "SchemaConfiguration": schema, "OutputFormatConfiguration": output})))
    assert got == ("InvalidArgumentException", "InputFormatConfiguration must not be null"), (
        f"Enabled conversion without InputFormatConfiguration answered {got!r}")
    names = _stream_names(fh)
    assert refused not in names, "the refused stream name is listed: the refusal created a stream"
    assert control in names, "the control stream is missing from ListDeliveryStreams"

    _delete_stream(fh, control, 180)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
