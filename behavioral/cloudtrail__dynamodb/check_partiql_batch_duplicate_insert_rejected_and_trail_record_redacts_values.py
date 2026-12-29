"""partiql-batch-duplicate-insert-rejected-and-trail-record-redacts-values."""
from __future__ import annotations

import gzip
import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "partiql-batch-duplicate-insert-rejected-and-trail-record-redacts-values"
GROUP = "audit"
SERVICES = ["cloudtrail", "dynamodb"]

# A trail writes a log file to its bucket roughly every five minutes.
_DELIVERY_BUDGET_S = 1200
_ROUND_GAP_S = 30
_ROUND_LIMIT = 10
_REDACTED = "***(Redacted)"
_DUPLICATE_MSG = "Duplicate primary key exists in table"
# A DynamoDB request id is 52 upper-case letters and digits.
_REQUEST_ID = re.compile(r"[A-Z0-9]{52}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _purge_bucket(s3, bucket: str) -> None:
    """Delete every object and then the bucket, emptying again if a final log file lands."""
    for attempt in range(6):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2 ** min(attempt, 3))


def _delivery_policy(bucket: str, partition: str, account: str, trail_arn: str) -> str:
    """The bucket policy that lets this one trail check the ACL and write its log files."""
    source = {"aws:SourceArn": trail_arn}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": source}},
            {"Sid": "LogWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {**source,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _collect(s3, bucket: str, prefix: str, read: set, by_request: dict) -> None:
    """Add every record of each not-yet-read log file under ``prefix``, keyed by request id."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in read or not key.endswith(".json.gz"):
                continue
            read.add(key)
            raw = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            for rec in json.loads(gzip.decompress(raw)).get("Records", []):
                if rec.get("requestID"):
                    by_request[rec["requestID"]] = rec


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A PartiQL batch whose INSERT is refused as a duplicate keeps the item its UPDATE wrote, and
    the trail delivers that batch with every non-key value redacted from its statements, while a
    classic PutItem's record names the item's attributes but carries none of their values.
    """
    ddb = ctx.client("dynamodb")
    trail_api = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    tagging = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-pqred-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tagging,
    )
    ctx.on_cleanup(_teardown(lambda: _remove_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    arn_shape = re.fullmatch(
        rf"arn:([^:]+):dynamodb:{re.escape(ctx.region)}:{ctx.account}:table/{re.escape(table)}",
        table_arn,
    )
    assert arn_shape, f"the table's ARN is {table_arn!r}"
    partition = arn_shape.group(1)

    bucket = ctx.unique_name("sim2real-xsvc-pqred-logs-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _purge_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tagging})

    trail = ctx.unique_name("sim2real-xsvc-pqred-trail-")
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(Bucket=bucket, Policy=_delivery_policy(bucket, partition, ctx.account, trail_arn))
    trail_api.create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                           IncludeGlobalServiceEvents=False, TagsList=tagging)
    ctx.on_cleanup(_teardown(lambda: trail_api.delete_trail(Name=trail), "TrailNotFoundException"))
    trail_api.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[{
            "Name": "one-table-item-activity",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]},
                {"Field": "resources.ARN", "Equals": [table_arn]},
            ],
        }],
    )
    trail_api.start_logging(Name=trail)
    logging_state = trail_api.get_trail_status(Name=trail)
    assert logging_state["IsLogging"] is True, f"the trail is not logging: {logging_state!r}"

    def _attempt(n: int) -> dict:
        key, held = f"acct-{n}", f"held-{n}"
        values = {name: f"v{secrets.token_hex(8)}" for name in ("put", "upd", "ins", "held")}
        put = ddb.put_item(TableName=table,
                           Item={"pk": {"S": key}, "memo": {"S": values["put"]}})
        ddb.put_item(TableName=table, Item={"pk": {"S": held}, "memo": {"S": values["held"]}})
        # One batch may not name the same key twice, so the refused INSERT targets another item.
        batch = ddb.batch_execute_statement(Statements=[
            {"Statement": f"UPDATE \"{table}\" SET memo = '{values['upd']}' WHERE pk = '{key}'"},
            {"Statement": f"INSERT INTO \"{table}\" VALUE {{'pk': '{held}', 'memo': '{values['ins']}'}}"},
        ])
        answers = batch["Responses"]
        assert len(answers) == 2, f"expected one response per statement, got {answers!r}"
        assert "Error" not in answers[0], f"the UPDATE of an existing item was refused: {answers[0]!r}"
        refusal = answers[1].get("Error", {})
        assert (refusal.get("Code"), refusal.get("Message")) == ("DuplicateItem", _DUPLICATE_MSG), (
            f"the INSERT of an existing key was answered {answers[1]!r}"
        )
        stored = ddb.get_item(TableName=table, Key={"pk": {"S": key}}, ConsistentRead=True)
        assert stored.get("Item", {}).get("memo") == {"S": values["upd"]}, (
            f"the updated item does not hold the UPDATE's value: {stored.get('Item')!r}"
        )
        kept = ddb.get_item(TableName=table, Key={"pk": {"S": held}}, ConsistentRead=True)
        assert kept.get("Item", {}).get("memo") == {"S": values["held"]}, (
            f"the refused INSERT changed the item it collided with: {kept.get('Item')!r}"
        )
        ids = {"put": put["ResponseMetadata"].get("RequestId"),
               "batch": batch["ResponseMetadata"].get("RequestId")}
        for call, rid in ids.items():
            assert isinstance(rid, str) and _REQUEST_ID.fullmatch(rid), (
                f"the {call} request id is {rid!r}"
            )
        return {"key": key, "held": held, "values": values, **ids}

    # Calls in the first moments after StartLogging can go unrecorded with nothing to report when
    # capture begins, so a fresh attempt is made on a new key until one is delivered whole.
    prefix = f"AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    left = ctx.time_left()
    budget_s = _DELIVERY_BUDGET_S if left is None else max(5.0, min(_DELIVERY_BUDGET_S, left - 240))
    deadline = time.monotonic() + budget_s
    read: set = set()
    by_request: dict = {}
    attempts: list = []
    next_attempt = time.monotonic()
    graded = None
    pause = 2.0
    while graded is None:
        if len(attempts) < _ROUND_LIMIT and time.monotonic() >= next_attempt:
            attempts.append(_attempt(len(attempts)))
            next_attempt = time.monotonic() + _ROUND_GAP_S
        _collect(s3, bucket, prefix, read, by_request)
        graded = next((a for a in attempts
                       if a["put"] in by_request and a["batch"] in by_request), None)
        if graded is None:
            assert time.monotonic() < deadline, (
                f"no attempt's PutItem and BatchExecuteStatement records were both delivered in "
                f"{budget_s:.0f}s; {len(by_request)} record(s) from {len(read)} file(s) arrived"
            )
            # Log files land minutes apart, so the bucket is read less often as the wait grows.
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    key, held, values = graded["key"], graded["held"], graded["values"]
    batch_rec = by_request[graded["batch"]]
    put_rec = by_request[graded["put"]]
    assert (batch_rec["eventName"], batch_rec["eventCategory"]) == ("BatchExecuteStatement", "Data"), (
        f"the batch was recorded as {batch_rec['eventName']!r} in {batch_rec['eventCategory']!r}"
    )
    statements = [i.get("statement") for i in batch_rec["requestParameters"]["requestItems"]]
    assert len(statements) == 2 and all(_REDACTED in s for s in statements), (
        f"each recorded statement should carry {_REDACTED!r} in place of its values: {statements!r}"
    )
    assert statements[0] == (
        f"UPDATE \"{table}\" SET memo = {_REDACTED} WHERE pk = '{key}'"
    ), f"the recorded UPDATE is {statements[0]!r}"
    assert statements[1] == (
        f"INSERT INTO \"{table}\" VALUE {{'pk': '{held}', 'memo': {_REDACTED}}}"
    ), f"the recorded INSERT is {statements[1]!r}"
    batch_text = json.dumps(batch_rec)
    leaked = [v for v in (values["upd"], values["ins"]) if v in batch_text]
    assert leaked == [], f"the batch record carries {len(leaked)} non-key value(s) the caller sent"

    assert put_rec["eventName"] == "PutItem", f"the PutItem was recorded as {put_rec['eventName']!r}"
    put_params = put_rec["requestParameters"]
    assert put_params["key"] == {"pk": key}, f"the PutItem record names the key {put_params['key']!r}"
    assert sorted(put_params["items"]) == ["memo", "pk"], (
        f"the PutItem record lists the attributes {put_params['items']!r}"
    )
    assert values["put"] not in json.dumps(put_rec), "the PutItem record carries the non-key value"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
