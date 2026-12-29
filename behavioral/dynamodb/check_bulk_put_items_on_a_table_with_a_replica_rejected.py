"""bulk-put-items-on-a-table-with-a-replica-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bulk-put-items-on-a-table-with-a-replica-rejected"
GROUP = "bulk-put-items"
SERVICES = ["dynamodb", "s3"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "CANCELLED", "FAILED"}


def _wait_s(ctx, want: float) -> float:
    """A wait of ``want`` seconds, shortened to what the runner budget still allows."""
    left = ctx.time_left()
    if left is None:
        return want
    return max(10.0, min(want, left - 20.0))


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version under ``bucket``, then the bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            gone = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if gone:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": gone, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _drop_table(ddb, table: str) -> None:
    try:
        ddb.delete_table(TableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    ddb.get_waiter("table_not_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _status(ddb, arn: str) -> str:
    return ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"][
        "BulkOperationStatus"]


def _settle_operation(ddb, arn: str) -> None:
    """Cancel the bulk run if it is still going, and wait for it to stop writing."""
    state = _status(ddb, arn)
    if state not in _DONE and state != "CANCELLING":
        try:
            ddb.cancel_bulk_operation(BulkOperationArn=arn)
        except ClientError as exc:
            # The run can finish between the read and the cancel; a refusal then is expected.
            state = _status(ddb, arn)
            if exc.response["Error"]["Code"] != "ValidationException" or state not in _DONE:
                raise
    deadline = time.monotonic() + 600
    while state not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {state!r} at teardown")
        time.sleep(2)
        state = _status(ddb, arn)


def _until_done(ctx, ddb, arn: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 1200.0)
    pause = 2.0
    while True:
        desc = ddb.describe_bulk_operation(BulkOperationArn=arn)["BulkOperationDescription"]
        if desc["BulkOperationStatus"] in _DONE:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"bulk operation still {desc['BulkOperationStatus']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _replica_region(ctx) -> str:
    """The one other Region the replica lives in."""
    return "us-east-1" if ctx.region != "us-east-1" else "us-east-2"


def _table_state(ddb, table: str) -> tuple:
    """``(TableStatus, {replica region: ReplicaStatus})``."""
    desc = ddb.describe_table(TableName=table)["Table"]
    return desc["TableStatus"], {r["RegionName"]: r.get("ReplicaStatus")
                                 for r in desc.get("Replicas", [])}


def _until_state(ctx, ddb, table: str, want: tuple, wait_s: float) -> None:
    deadline = time.monotonic() + _wait_s(ctx, wait_s)
    pause = 2.0
    while True:
        state = _table_state(ddb, table)
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"table state stayed {state!r}, waiting for {want!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _remove_replica(ddb, table: str, region: str) -> None:
    """Remove the replica if the table still has it, then wait until it no longer lists."""
    try:
        status, replicas = _table_state(ddb, table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if region in replicas and replicas[region] != "DELETING":
        # A replica still being created cannot be removed yet: wait for it to settle first.
        deadline = time.monotonic() + 240
        while (status, replicas.get(region)) != ("ACTIVE", "ACTIVE"):
            if time.monotonic() > deadline:
                raise AssertionError(f"replica in {region} stayed {replicas!r} before removal")
            time.sleep(10)  # poll-interval: a replica change takes minutes; fewer reads
            status, replicas = _table_state(ddb, table)
        ddb.update_table(TableName=table, ReplicaUpdates=[{"Delete": {"RegionName": region}}])
    deadline = time.monotonic() + 600
    while _table_state(ddb, table) != ("ACTIVE", {}):
        if time.monotonic() > deadline:
            raise AssertionError(f"replica in {region} still listed at teardown")
        time.sleep(10)  # poll-interval: a replica change takes minutes; fewer reads


def _add_replica(ddb, table: str, region: str) -> None:
    """Add the replica; DynamoDB's own first call to the other Region can be refused for its
    token while cross-Region access settles, so that one refusal is retried a few times."""
    for attempt in range(6):
        try:
            ddb.update_table(TableName=table, ReplicaUpdates=[{"Create": {"RegionName": region}}])
            return
        except ClientError as exc:
            err = exc.response["Error"]
            settling = (err["Code"] == "AccessDeniedException"
                        and "UnrecognizedClientException" in err.get("Message", ""))
            if not settling or attempt == 5:
                raise
            time.sleep(2 * 2 ** attempt)


def _start(ddb, table: str, bucket: str, prefix: str):
    return ddb.start_bulk_put_items(
        ClientToken=str(uuid.uuid4()),
        TableName=table,
        InputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": prefix,
                              "InputFormat": "DYNAMODB_JSON"},
        OutputS3Configuration={"S3Bucket": bucket, "S3KeyPrefix": "results",
                               "OutputType": ["ERROR"]},
    )["BulkOperationDescription"]["BulkOperationArn"]


def _item(ddb, table: str, key: str):
    return ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True).get("Item")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBulkPutItems on a table that has a replica in another Region is refused and writes
    nothing; the same request succeeds on that table before the replica is added and after it goes.

    Reference: https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/BulkPutItems.Considerations.html
    """
    ddb = ctx.client("dynamodb")
    s3 = ctx.client("s3")
    other = _replica_region(ctx)
    bucket = ctx.unique_name("sim2real-bpglobal-").lower()
    table = ctx.unique_name("sim2real-bpglobal-t-")

    where = {}
    if ctx.region != "us-east-1":
        where["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    for prefix, key in (("before/", "k-before"), ("during/", "k-during")):
        line = json.dumps({"Item": {"pk": {"S": key}, "v": {"S": prefix}}}) + "\n"
        s3.put_object(Bucket=bucket, Key=f"{prefix}records.json", Body=line.encode())

    ddb.create_table(
        TableName=table, BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        StreamSpecification={"StreamEnabled": True, "StreamViewType": "NEW_AND_OLD_IMAGES"},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_table(ddb, table))
    ddb.get_waiter("table_exists").wait(
        TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 150})

    first = _start(ddb, table, bucket, "before/")
    ctx.on_cleanup(lambda a=first: _settle_operation(ddb, a))
    done = _until_done(ctx, ddb, first)
    assert done["BulkOperationStatus"] == "COMPLETED", (
        f"the bulk put on the single-Region table ended {done['BulkOperationStatus']!r} "
        f"with failure code {done.get('FailureCode')!r}"
    )
    assert _item(ddb, table, "k-before") is not None, "the control bulk put wrote no item"

    _add_replica(ddb, table, other)
    ctx.on_cleanup(lambda: _remove_replica(ddb, table, other))
    _until_state(ctx, ddb, table, ("ACTIVE", {other: "ACTIVE"}), 1500.0)

    try:
        refused = _start(ddb, table, bucket, "during/")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        ctx.on_cleanup(lambda a=refused: _settle_operation(ddb, a))
        raise AssertionError(f"a bulk put on a table with a replica was accepted as {refused!r}")
    want = ("ValidationException",
            f"Bulk operations are not supported for global table replica: {table}")
    assert got == want, f"the refusal was {got!r}, expected {want!r}"
    assert _item(ddb, table, "k-during") is None, "the refused bulk put still wrote its item"

    _remove_replica(ddb, table, other)
    again = _start(ddb, table, bucket, "during/")
    ctx.on_cleanup(lambda a=again: _settle_operation(ddb, a))
    redo = _until_done(ctx, ddb, again)
    assert redo["BulkOperationStatus"] == "COMPLETED", (
        f"the same bulk put after the replica was removed ended {redo['BulkOperationStatus']!r} "
        f"with failure code {redo.get('FailureCode')!r}"
    )
    landed = _item(ddb, table, "k-during")
    assert landed == {"pk": {"S": "k-during"}, "v": {"S": "during/"}}, (
        f"the accepted bulk put left the item as {landed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
