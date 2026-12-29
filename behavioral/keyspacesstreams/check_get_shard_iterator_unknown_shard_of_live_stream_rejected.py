"""get-shard-iterator-unknown-shard-of-live-stream-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-shard-iterator-unknown-shard-of-live-stream-rejected"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]
SHARD_ID = re.compile(r"shardId-[0-9]+-[0-9a-f]+")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetShardIterator on an enabled stream refuses a well-formed shardId the stream does not list,
    while a shard the stream lists yields an iterator GetRecords reads.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/StreamsAPIReference/API_GetShardIterator.html
    """
    keyspaces = ctx.client("keyspaces")
    streams = ctx.client("keyspacesstreams")
    keyspace = re.sub(r"[^a-zA-Z0-9_]", "_", ctx.unique_name("sim2real_shardref_ks"))[:48]
    table = "ledger"

    keyspaces.create_keyspace(keyspaceName=keyspace, tags=[{"key": "sim2real", "value": CHECK}])
    ctx.on_cleanup(lambda: _drop_keyspace(keyspaces, keyspace))
    _create_table(keyspaces, keyspace, table)
    ctx.on_cleanup(lambda: _drop_table(keyspaces, keyspace, table))

    stream_arn = _wait_for_stream(ctx, keyspaces, keyspace, table)
    arn_form = (
        rf"arn:aws[a-z-]*:cassandra:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:"
        rf"/keyspace/{re.escape(keyspace)}/table/{re.escape(table)}/stream/[^/]+"
    )
    assert re.fullmatch(arn_form, stream_arn), (
        f"latestStreamArn should name this table's stream in this account and Region, got {stream_arn!r}"
    )
    stream = _wait_stream_enabled(ctx, streams, stream_arn)
    listed = [s["shardId"] for s in stream["shards"]]
    assert listed, f"an enabled stream should list at least one shard, got {stream['shards']!r}"
    for sid in listed:
        assert isinstance(sid, str) and SHARD_ID.fullmatch(sid) and 28 <= len(sid) <= 65, (
            f"shard id should be shardId-<n>-<hex> of 28..65 characters, got {sid!r}"
        )

    # A listed shard id with its digits replaced keeps the form and length of a real one.
    unknown = re.sub(r"[0-9]", "0", listed[0])
    if unknown in listed:
        unknown = re.sub(r"[0-9]", "9", listed[0])
    assert unknown not in listed, f"could not derive an unlisted shard id from {listed!r}"

    good = streams.get_shard_iterator(
        streamArn=stream_arn, shardId=listed[0], shardIteratorType="TRIM_HORIZON"
    )["shardIterator"]
    _assert_iterator(good, "the TRIM_HORIZON iterator of a listed shard")
    page = streams.get_records(shardIterator=good, maxResults=10)
    assert page["changeRecords"] == [], (
        f"a stream with no writes yet should read no records, got {page['changeRecords']!r}"
    )
    following = page.get("nextShardIterator")
    _assert_iterator(following, "the nextShardIterator of an open shard")
    again = streams.get_records(shardIterator=following, maxResults=10)
    assert again["changeRecords"] == [], (
        f"the next iterator of an unwritten shard should read no records, got {again['changeRecords']!r}"
    )

    code, message = _refusal(
        lambda: streams.get_shard_iterator(
            streamArn=stream_arn, shardId=unknown, shardIteratorType="TRIM_HORIZON"
        )
    )
    assert code == "ResourceNotFoundException", f"expected ResourceNotFoundException, got {code!r}: {message!r}"
    assert message == "Requested resource not found", f"unexpected message {message!r}"

    after = streams.get_stream(streamArn=stream_arn)
    assert sorted(s["shardId"] for s in after["shards"]) == sorted(listed), (
        f"the refused call should leave the shard list as it was, got {after['shards']!r}"
    )


def _assert_iterator(iterator, label: str) -> None:
    assert isinstance(iterator, str) and 1 <= len(iterator) <= 4096, (
        f"{label} should be a string of 1..4096 characters, got {type(iterator).__name__} "
        f"of length {len(iterator) if isinstance(iterator, str) else None}"
    )


def _refusal(call):
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {out!r}")


def _create_table(keyspaces, keyspace: str, table: str) -> None:
    """Creates the CDC table, retrying while the new keyspace is not yet visible to CreateTable."""
    for attempt in range(10):
        try:
            keyspaces.create_table(
                keyspaceName=keyspace,
                tableName=table,
                schemaDefinition={
                    "allColumns": [{"name": "entry", "type": "text"}, {"name": "amount", "type": "int"}],
                    "partitionKeys": [{"name": "entry"}],
                },
                capacitySpecification={"throughputMode": "PAY_PER_REQUEST"},
                cdcSpecification={"status": "ENABLED", "viewType": "NEW_IMAGE"},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 8))


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 90))


def _wait_for_stream(ctx, keyspaces, keyspace: str, table: str) -> str:
    deadline = time.monotonic() + _cap(ctx, 240)
    last = None
    while True:
        try:
            last = keyspaces.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if last and last.get("status") == "ACTIVE" and last.get("latestStreamArn"):
            return last["latestStreamArn"]
        if time.monotonic() > deadline:
            raise AssertionError(f"table never became ACTIVE with a stream; last status {last and last.get('status')!r}")
        time.sleep(2)


def _wait_stream_enabled(ctx, streams, stream_arn: str) -> dict:
    deadline = time.monotonic() + _cap(ctx, 180)
    while True:
        stream = streams.get_stream(streamArn=stream_arn)
        if stream["streamStatus"] == "ENABLED":
            return stream
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {stream['streamStatus']!r}, never ENABLED")
        time.sleep(2)


def _drop_table(keyspaces, keyspace: str, table: str) -> None:
    try:
        keyspaces.delete_table(keyspaceName=keyspace, tableName=table)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_keyspace(keyspaces, keyspace: str) -> None:
    """Deletes the keyspace once its table delete has finished; a pending one answers Conflict."""
    for attempt in range(10):
        try:
            keyspaces.delete_keyspace(keyspaceName=keyspace)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
