"""ddb-stream-esm-s3-on-failure-destination-receives-the-discarded-batch."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ddb-stream-esm-s3-on-failure-destination-receives-the-discarded-batch"
GROUP = "event-propagation"
SERVICES = ["dynamodb", "lambda", "s3"]

_HANDLER = "def handler(event, context):\n    raise RuntimeError('reject every batch')\n"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless the code means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _empty_bucket(s3, bucket: str):
    def run_empty() -> None:
        try:
            for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    return run_empty


def _reap_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s so a wait fails with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _delete_mapping(lam, uuid: str):
    """A cleanup that deletes the mapping and waits until Lambda no longer knows it."""

    def run_delete() -> None:
        try:
            lam.delete_event_source_mapping(UUID=uuid)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 300
        while True:
            try:
                lam.get_event_source_mapping(UUID=uuid)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            if time.monotonic() > deadline:
                raise TimeoutError(f"event source mapping {uuid} still exists 300 s after its delete")
            time.sleep(2)

    return run_delete


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", _HANDLER)
    return buf.getvalue()


@tags("axis:negative-delivery", "cap:c2", "cap:c3", "concern:data-plane", "concern:eventing",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A DynamoDB stream mapping whose function always fails, with MaximumRetryAttempts=0 and an
    S3 bucket as its on-failure destination, writes the discarded batch's record to that bucket.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/services-dynamodb-errors.html
    """
    ddb = ctx.client("dynamodb")
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-xsvc-ddbs3f-")

    params = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=name, **params)
    ctx.on_cleanup(_empty_bucket(s3, name))

    ddb.create_table(
        TableName=name,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_IMAGE"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=name))
    ddb.get_waiter("table_exists").wait(TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    stream_arn = ddb.describe_table(TableName=name)["Table"]["LatestStreamArn"]

    role_arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                                "Principal": {"Service": "lambda.amazonaws.com"}}]}),
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="stream-and-dest", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["dynamodb:DescribeStream", "dynamodb:GetRecords",
                                           "dynamodb:GetShardIterator", "dynamodb:ListStreams"],
             "Resource": stream_arn},
            {"Effect": "Allow", "Action": ["s3:PutObject", "s3:ListBucket"],
             "Resource": [f"arn:aws:s3:::{name}", f"arn:aws:s3:::{name}/*"]},
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream",
                                           "logs:PutLogEvents"], "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="stream-and-dest"),
                             "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    deadline = time.monotonic() + 60
    while True:
        try:
            lam.create_function(FunctionName=name, Runtime="python3.12", Role=role_arn,
                                Handler="index.handler", Code={"ZipFile": _zip()})
            break
        except ClientError as exc:
            # A just-created role can take seconds before Lambda may assume it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    esm = lam.create_event_source_mapping(
        EventSourceArn=stream_arn, FunctionName=name, StartingPosition="TRIM_HORIZON", BatchSize=1,
        MaximumRetryAttempts=0, DestinationConfig={"OnFailure": {"Destination": f"arn:aws:s3:::{name}"}},
    )
    ctx.on_cleanup(_delete_mapping(lam, esm["UUID"]))
    deadline = time.monotonic() + _budget_s(ctx, 300)
    while lam.get_event_source_mapping(UUID=esm["UUID"])["State"] != "Enabled":
        assert time.monotonic() < deadline, "the mapping never became Enabled"
        time.sleep(2)

    ddb.put_item(TableName=name, Item={"pk": {"S": "poison"}})
    deadline = time.monotonic() + _budget_s(ctx, 240)
    objects = []
    while not objects and time.monotonic() < deadline:
        objects = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if not objects:
            time.sleep(2)
    assert objects, "no on-failure record reached the S3 destination after the batch was discarded"
    record = json.loads(s3.get_object(Bucket=name, Key=objects[0]["Key"])["Body"].read())
    condition = record.get("requestContext", {}).get("condition")
    assert condition == "RetryAttemptsExhausted", f"the record's requestContext.condition is {condition!r}"
    info = record.get("DDBStreamBatchInfo", {})
    assert info.get("streamArn") == stream_arn and info.get("batchSize") == 1, (
        f"the record's DDBStreamBatchInfo is {info!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
