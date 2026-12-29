"""get-shard-iterator-refused-call-is-delivered-as-a-data-event-rejected."""
from __future__ import annotations

import gzip
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-shard-iterator-refused-call-is-delivered-as-a-data-event-rejected"
GROUP = "audit"
SERVICES = ["cloudtrail", "keyspacesstreams"]

# A trail writes its log files to the bucket about every five minutes; 20 minutes bounds it.
_DELIVERY_BUDGET_S = 1200
_ROUND_GAP_S = 45  # spacing between repeated rounds of calls, not a poll interval
_ROUND_LIMIT = 10


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cql_name(ctx, stem: str) -> str:
    """A unique keyspace or table name: letters, digits and underscores, at most 48 characters."""
    return re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name(stem))[:48]


def _drop_table_and_wait(kc, keyspace: str, table: str) -> None:
    kc.delete_table(keyspaceName=keyspace, tableName=table)
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            kc.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"table {keyspace}.{table} still present 180 s after DeleteTable")


def _drop_keyspace(kc, keyspace: str) -> None:
    """Delete the keyspace, waiting out a table delete that still holds it."""
    pause = 1.0
    for attempt in range(10):
        try:
            kc.delete_keyspace(keyspaceName=keyspace)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _cdc_stream_arn(ctx, kc, keyspace: str, table: str) -> str:
    """Poll GetTable until the table is ACTIVE with CDC ENABLED; return its latest stream ARN,
    which must be this table's stream ARN with a millisecond timestamp label."""
    form = (rf"arn:aws[a-z-]*:cassandra:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            rf":/keyspace/{re.escape(keyspace)}/table/{re.escape(table)}"
            r"/stream/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}")
    last = None
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            last = kc.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = None
        if last and last.get("status") == "ACTIVE" and \
                (last.get("cdcSpecification") or {}).get("status") == "ENABLED":
            arn = last.get("latestStreamArn")
            assert isinstance(arn, str) and re.fullmatch(form, arn), (
                "latestStreamArn is not arn:<partition>:cassandra:<region>:<account>:/keyspace/"
                f"<keyspace>/table/<table>/stream/<timestamp> for this table: "
                f"{str(arn).replace(ctx.account, '<account>')!r}"
            )
            return arn
        time.sleep(2)
    raise AssertionError(f"table never reached ACTIVE with CDC ENABLED: {last!r}")


def _refusal(call) -> dict:
    """The error ``call`` raises; a success raises AssertionError."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response
    raise AssertionError(f"GetShardIterator for a shard the stream never issued succeeded: {out!r}")


def _drain_and_remove_bucket(s3, bucket: str) -> None:
    """Delete every object and then the bucket, again when a late log file lands meanwhile."""
    pause = 1.0
    for attempt in range(8):
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        try:
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "BucketNotEmpty" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _log_bucket_policy(partition: str, bucket: str, account: str, trail_arn: str) -> str:
    """Let only this trail check the bucket ACL and write under the account's log prefix."""
    scoped = {"aws:SourceArn": trail_arn}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AclRead", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}",
             "Condition": {"StringEquals": scoped}},
            {"Sid": "LogWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": f"arn:{partition}:s3:::{bucket}/AWSLogs/{account}/*",
             "Condition": {"StringEquals": {**scoped,
                                            "s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _collect(s3, bucket: str, prefix: str, opened: set, by_request: dict) -> None:
    """Add the records of every log file under ``prefix`` not opened yet, keyed by requestID."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            if obj["Key"] in opened or not obj["Key"].endswith(".json.gz"):
                continue
            opened.add(obj["Key"])
            raw = s3.get_object(Bucket=bucket, Key=obj["Key"])["Body"].read()
            for record in json.loads(gzip.decompress(raw)).get("Records", []):
                if record.get("requestID"):
                    by_request[record["requestID"]] = record


def _logging_trail(ctx, ct, s3, stem: str, table_arn: str) -> tuple:
    """A trail of this table's data events into a bucket of its own; returns (bucket, trail)."""
    partition = table_arn.split(":")[1]
    bucket = ctx.unique_name(f"sim2real-xsvc-{stem}-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: _drain_and_remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    trail = ctx.unique_name(f"sim2real-xsvc-{stem}-trail-")
    trail_arn = f"arn:{partition}:cloudtrail:{ctx.region}:{ctx.account}:trail/{trail}"
    s3.put_bucket_policy(Bucket=bucket,
                         Policy=_log_bucket_policy(partition, bucket, ctx.account, trail_arn))
    ct.create_trail(Name=trail, S3BucketName=bucket, IsMultiRegionTrail=False,
                    IncludeGlobalServiceEvents=False,
                    TagsList=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    # The documented data event type for Keyspaces DML, scoped to the one table.
    ct.put_event_selectors(
        TrailName=trail,
        AdvancedEventSelectors=[{
            "Name": "one-keyspaces-table",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::Cassandra::Table"]},
                {"Field": "resources.ARN", "StartsWith": [table_arn]},
            ],
        }],
    )
    ct.start_logging(Name=trail)
    status = ct.get_trail_status(Name=trail)
    assert status["IsLogging"] is True, f"the trail is not logging after StartLogging: {status!r}"
    return bucket, trail


def _deliver_rounds(ctx, ct, s3, bucket: str, trail: str, one_round, labels: tuple) -> dict:
    """Repeat ``one_round`` until a round's calls are all delivered; return that round.

    Capture begins some time after StartLogging and nothing reports when, so a round repeats
    until one is delivered whole, and every round after it is awaited before the trail stops.
    """
    prefix = f"AWSLogs/{ctx.account}/CloudTrail/{ctx.region}/"
    left = ctx.time_left()
    budget = _DELIVERY_BUDGET_S if left is None else max(60.0, min(_DELIVERY_BUDGET_S, left - 300))
    deadline = time.monotonic() + budget
    opened: set = set()
    by_request: dict = {}
    rounds: list = []
    due = time.monotonic()
    pause = 2.0
    while True:
        whole = [i for i, r in enumerate(rounds) if all(r[k] in by_request for k in labels)]
        if whole and all(i in whole for i in range(whole[0], len(rounds))):
            break
        if not whole and len(rounds) < _ROUND_LIMIT and time.monotonic() >= due:
            rounds.append(one_round())
            due = time.monotonic() + _ROUND_GAP_S
        if time.monotonic() > deadline:
            status = ct.get_trail_status(Name=trail)
            raise AssertionError(
                f"after {budget:.0f}s and {len(rounds)} round(s) no round was delivered whole: "
                f"{len(opened)} log file(s), {len(by_request)} record(s); delivery error "
                f"{status.get('LatestDeliveryError')!r}"
            )
        # Log files land minutes apart, so the reads back off from 2 s.
        time.sleep(pause)
        pause = min(pause * 1.6, 30.0)
        _collect(s3, bucket, prefix, opened, by_request)
    ct.stop_logging(Name=trail)
    chosen = rounds[whole[0]]
    return {**{k: by_request[chosen[k]] for k in labels}, "round": chosen}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:eventing",
      "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A trail logging the table's Cassandra table data events delivers a GetShardIterator refused
    for an unknown shard with ResourceNotFoundException, beside the accepted call without one.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/devguide/logging-using-cloudtrail.html
    """
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    label = [{"key": "sim2real", "value": CHECK}]

    keyspace = _cql_name(ctx, "sim2real_ctsi_ks")
    table = _cql_name(ctx, "sim2real_ctsi_tb")
    kc.create_keyspace(keyspaceName=keyspace, tags=label)
    ctx.on_cleanup(_teardown(lambda: _drop_keyspace(kc, keyspace), "ResourceNotFoundException"))
    for attempt in range(10):
        try:
            kc.create_table(
                keyspaceName=keyspace,
                tableName=table,
                schemaDefinition={
                    "allColumns": [{"name": "device", "type": "text"},
                                   {"name": "reading", "type": "double"}],
                    "partitionKeys": [{"name": "device"}],
                },
                capacitySpecification={"throughputMode": "PAY_PER_REQUEST"},
                cdcSpecification={"status": "ENABLED", "viewType": "NEW_AND_OLD_IMAGES"},
                tags=label,
            )
            break
        except ClientError as exc:
            # A new keyspace can be refused as not found for a few seconds after CreateKeyspace.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(2 ** min(attempt, 3))
    ctx.on_cleanup(_teardown(lambda: _drop_table_and_wait(kc, keyspace, table),
                             "ResourceNotFoundException"))
    stream_arn = _cdc_stream_arn(ctx, kc, keyspace, table)
    table_arn = kc.get_table(keyspaceName=keyspace, tableName=table)["resourceArn"].rstrip("/")
    assert stream_arn.startswith(f"{table_arn}/stream/"), (
        f"the stream ARN {stream_arn!r} is not under its table ARN {table_arn!r}"
    )
    shard = kss.get_stream(streamArn=stream_arn)["shards"][0]["shardId"]
    assert isinstance(shard, str) and 28 <= len(shard) <= 65 and \
        re.fullmatch(r"shardId-\d+-[0-9a-f]{8,}", shard), (
            f"the stream's first shard id is not shardId-<digits>-<hex> of 28 to 65 "
            f"characters: {shard!r}"
        )
    bucket, trail = _logging_trail(ctx, ct, s3, "ctsi", table_arn)
    # A shard id of the same form that this stream never issued.
    unknown = shard[:-8] + ("00000000" if not shard.endswith("00000000") else "11111111")

    def one_round() -> dict:
        accepted = kss.get_shard_iterator(streamArn=stream_arn, shardId=shard,
                                          shardIteratorType="TRIM_HORIZON")
        iterator = accepted.get("shardIterator")
        assert isinstance(iterator, str) and 1 <= len(iterator) <= 4096, (
            f"GetShardIterator returned a shardIterator that is not a string of 1 to 4096 "
            f"characters: {type(iterator).__name__} of length {len(iterator or '')}"
        )
        refused = _refusal(lambda: kss.get_shard_iterator(
            streamArn=stream_arn, shardId=unknown, shardIteratorType="TRIM_HORIZON"))
        got = (refused["Error"]["Code"], refused["Error"]["Message"])
        assert got == ("ResourceNotFoundException", "Requested resource not found"), (
            f"GetShardIterator for a shard the stream never issued was refused with {got!r}"
        )
        return {"accepted": accepted["ResponseMetadata"]["RequestId"],
                "refused": refused["ResponseMetadata"]["RequestId"], "message": got[1]}

    found = _deliver_rounds(ctx, ct, s3, bucket, trail, one_round, ("accepted", "refused"))

    fields = ("eventSource", "eventName", "eventCategory", "managementEvent", "readOnly",
              "errorCode", "errorMessage")
    shapes = {k: {f: found[k].get(f) for f in fields} for k in ("accepted", "refused")}
    common = {"eventSource": "cassandra.amazonaws.com", "eventName": "GetShardIterator",
              "eventCategory": "Data", "managementEvent": False, "readOnly": True}
    assert shapes == {
        "accepted": {**common, "errorCode": None, "errorMessage": None},
        "refused": {**common, "errorCode": "ResourceNotFoundException",
                    "errorMessage": found["round"]["message"]},
    }, f"the two GetShardIterator calls were delivered as {shapes!r}"
    for k, wanted_shard in (("accepted", shard), ("refused", unknown)):
        named = sorted((r.get("type"), r.get("ARN")) for r in found[k].get("resources", []))
        assert named == [("AWS::Cassandra::Stream", stream_arn),
                         ("AWS::Cassandra::Table", table_arn)], (
            f"the {k} GetShardIterator record names resources {named!r}"
        )
        params = found[k].get("requestParameters") or {}
        sent = (params.get("streamArn"), params.get("shardId"), params.get("shardIteratorType"))
        assert sent == (stream_arn, wanted_shard, "TRIM_HORIZON"), (
            f"the {k} GetShardIterator record carries requestParameters {params!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
