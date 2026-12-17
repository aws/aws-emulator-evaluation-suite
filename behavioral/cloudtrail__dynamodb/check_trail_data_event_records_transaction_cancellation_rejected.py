"""trail-data-event-records-transaction-cancellation-rejected."""
from __future__ import annotations

import gzip
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-data-event-records-transaction-cancellation-rejected"
GROUP = "audit"
SERVICES = ["cloudtrail", "dynamodb"]

# CloudTrail delivers a trail's log files to its bucket about every five minutes.
_DELIVERY_BUDGET_S = 1200
_ROUND_SPACING_S = 30  # spacing between repeated call rounds, not a poll interval
_MAX_ROUNDS = 8
_CALLS = ("seed", "refused", "GetItem", "accepted")
_CANCELLED_MSG = (
    "Transaction cancelled, please refer cancellation reasons for specific reasons "
    "[ConditionalCheckFailed, None]"
)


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


def _refusal(call):
    """The ClientError response ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"the transaction whose condition fails was committed: {out!r}")


def _drop_table(ddb, name: str) -> None:
    ddb.delete_table(TableName=name)
    ddb.get_waiter("table_not_exists").wait(
        TableName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _empty_and_drop_bucket(s3, bucket: str) -> None:
    """Empty and delete ``bucket``, again if a last log file lands while it empties."""
    for attempt in range(8):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 7:
                raise
        time.sleep(2 ** min(attempt, 4))


def _trail_bucket_policy(bucket: str, partition: str, account: str, trail_arn: str) -> str:
    cond = {"StringEquals": {"aws:SourceArn": trail_arn}}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": cond},
            {"Sid": "TrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {"aws:SourceArn": trail_arn,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _delivered_records(s3, bucket: str, prefix: str, seen: set, records: dict) -> None:
    """Read every log file under ``prefix`` not read yet into ``records`` keyed by requestID."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key in seen or not key.endswith(".json.gz"):
                continue
            seen.add(key)
            body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
            for rec in json.loads(gzip.decompress(body)).get("Records", []):
                if rec.get("requestID"):
                    records[rec["requestID"]] = rec


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane",
      "concern:eventing", "plane:data", "dp:api")
def run(ctx) -> None:
    """A TransactWriteItems cancelled by one failed condition writes neither item, and the trail
    logging the table's data events delivers it with TransactionCanceledException and the
    cancellation-reason message the caller got, beside the committed transaction's clean record.
    """
    ddb = ctx.client("dynamodb")
    cloudtrail = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    table = ctx.unique_name("sim2real-xsvc-cttx-")
    ddb.create_table(
        TableName=table,
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: _drop_table(ddb, table), "ResourceNotFoundException"))
    ddb.get_waiter("table_exists").wait(TableName=table, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    table_arn = ddb.describe_table(TableName=table)["Table"]["TableArn"]
    partition = table_arn.split(":")[1]

    bucket = ctx.unique_name("sim2real-xsvc-cttx-log-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    trail = ctx.unique_name("sim2real-xsvc-cttx-trail-")
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(Bucket=bucket,
                         Policy=_trail_bucket_policy(bucket, partition, ctx.account, trail_arn))
    cloudtrail.create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                            IncludeGlobalServiceEvents=False, TagsList=tag)
    ctx.on_cleanup(_teardown(lambda: cloudtrail.delete_trail(Name=trail), "TrailNotFoundException"))
    cloudtrail.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[{
            "Name": "one-table-data-events",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::DynamoDB::Table"]},
                {"Field": "resources.ARN", "Equals": [table_arn]},
            ],
        }],
    )
    cloudtrail.start_logging(Name=trail)
    status = cloudtrail.get_trail_status(Name=trail)
    assert status["IsLogging"] is True, f"the trail is not logging after StartLogging: {status!r}"

    def _round(n: int) -> dict:
        first = {"pk": {"S": f"cart-{n}"}}
        second = {"pk": {"S": f"stock-{n}"}}
        seed = ddb.batch_write_item(RequestItems={table: [
            {"PutRequest": {"Item": {**first, "rev": {"N": "1"}}}},
            {"PutRequest": {"Item": {**second, "rev": {"N": "1"}}}},
        ]})
        assert not seed.get("UnprocessedItems"), f"seed writes left over: {seed!r}"
        bump = {":next": {"N": "2"}}
        refused = _refusal(lambda: ddb.transact_write_items(TransactItems=[
            {"Put": {"TableName": table, "Item": {**first, "rev": {"N": "9"}},
                     "ConditionExpression": "attribute_not_exists(pk)"}},
            {"Update": {"TableName": table, "Key": second, "UpdateExpression": "SET rev = :next",
                        "ExpressionAttributeValues": bump}},
        ]))
        got = (refused["Error"]["Code"], refused["Error"]["Message"])
        assert got == ("TransactionCanceledException", _CANCELLED_MSG), (
            f"a transaction with one failing condition was answered {got!r}"
        )
        reasons = [r.get("Code") for r in refused.get("CancellationReasons", [])]
        assert reasons == ["ConditionalCheckFailed", "None"], (
            f"cancellation reasons were {reasons!r}"
        )
        read = ddb.batch_get_item(RequestItems={table: {"Keys": [first, second],
                                                        "ConsistentRead": True}})
        revs = sorted((i["pk"]["S"], i["rev"]["N"]) for i in read["Responses"][table])
        assert revs == [(f"cart-{n}", "1"), (f"stock-{n}", "1")], (
            f"the cancelled transaction wrote part of its items: {revs!r}"
        )
        accepted = ddb.transact_write_items(TransactItems=[
            {"Update": {"TableName": table, "Key": first, "UpdateExpression": "SET rev = :next",
                        "ConditionExpression": "attribute_exists(pk)",
                        "ExpressionAttributeValues": bump}},
            {"Update": {"TableName": table, "Key": second, "UpdateExpression": "SET rev = :next",
                        "ExpressionAttributeValues": bump}},
        ])
        return {
            "seed": seed["ResponseMetadata"]["RequestId"],
            "refused": refused["ResponseMetadata"]["RequestId"],
            "GetItem": read["ResponseMetadata"]["RequestId"],
            "accepted": accepted["ResponseMetadata"]["RequestId"],
            "message": got[1],
        }

    # Calls made in the first moments after StartLogging may go unrecorded and nothing reports
    # when capture begins, so the round repeats on a fresh item until a record of any round
    # arrives, and the first round delivered whole is graded.
    prefix = f"AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    left = ctx.time_left()
    budget_s = _DELIVERY_BUDGET_S if left is None else min(_DELIVERY_BUDGET_S, left - 240)
    deadline = time.monotonic() + budget_s
    seen: set = set()
    records: dict = {}
    rounds: list = []
    next_round = time.monotonic()
    graded = None
    pause = 1.0
    while True:
        # A round that is partly delivered may straddle the start of capture; one more round
        # after it is captured whole.
        first = next((i for i, r in enumerate(rounds) if any(r[k] in records for k in _CALLS)),
                     None)
        more = first is None or len(rounds) <= first + 1
        if more and len(rounds) < _MAX_ROUNDS and time.monotonic() >= next_round:
            rounds.append(_round(len(rounds)))
            next_round = time.monotonic() + _ROUND_SPACING_S
        _delivered_records(s3, bucket, prefix, seen, records)
        whole = [i for i, r in enumerate(rounds) if {r[k] for k in _CALLS} <= set(records)]
        if whole and graded is None:
            graded = whole[0]
        # Every round after the graded one was captured too; wait for it so nothing is still
        # on its way to the bucket at teardown.
        if graded is not None and all(i in whole for i in range(graded, len(rounds))):
            break
        if time.monotonic() > deadline:
            status = cloudtrail.get_trail_status(Name=trail)
            raise AssertionError(
                f"after {budget_s:.0f}s and {len(rounds)} round(s) the trail had delivered "
                f"rounds {whole!r} whole; {len(seen)} log file(s), {len(records)} record(s) "
                f"read; delivery error {status.get('LatestDeliveryError')!r}"
            )
        # A trail delivers log files minutes apart, so the reads back off from 2 s.
        pause = min(pause * 1.5, 15.0)
        time.sleep(pause)
    cloudtrail.stop_logging(Name=trail)
    wanted = rounds[graded]

    after = ddb.batch_get_item(RequestItems={table: {
        "Keys": [{"pk": {"S": f"cart-{graded}"}}, {"pk": {"S": f"stock-{graded}"}}],
        "ConsistentRead": True}})
    revs = sorted(i["rev"]["N"] for i in after["Responses"][table])
    assert revs == ["2", "2"], f"the committed transaction left revisions {revs!r}"

    bad = records[wanted["refused"]]
    shape = {f: bad.get(f) for f in ("eventSource", "eventName", "eventCategory", "managementEvent",
                                     "readOnly", "errorCode", "errorMessage")}
    assert shape == {
        "eventSource": "dynamodb.amazonaws.com", "eventName": "TransactWriteItems",
        "eventCategory": "Data", "managementEvent": False, "readOnly": False,
        "errorCode": "TransactionCanceledException", "errorMessage": wanted["message"],
    }, f"the cancelled TransactWriteItems was delivered as {shape!r}"
    assert {"type": "AWS::DynamoDB::Table", "ARN": table_arn} in [
        {"type": r.get("type"), "ARN": r.get("ARN")} for r in bad.get("resources", [])
    ], f"the cancelled transaction's record names resources {bad.get('resources')!r}"

    fields = ("eventName", "readOnly", "errorCode", "errorMessage")
    clean = {label: {f: records[wanted[label]].get(f) for f in fields}
             for label in ("accepted", "GetItem")}
    assert clean == {
        "accepted": {"eventName": "TransactWriteItems", "readOnly": False, "errorCode": None,
                     "errorMessage": None},
        "GetItem": {"eventName": "BatchGetItem", "readOnly": True, "errorCode": None,
                    "errorMessage": None},
    }, f"the accepted write and the read-back were delivered as {clean!r}"



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
