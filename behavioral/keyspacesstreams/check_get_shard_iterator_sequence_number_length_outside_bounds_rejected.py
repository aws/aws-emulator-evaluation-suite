"""get-shard-iterator-sequence-number-length-outside-bounds-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "get-shard-iterator-sequence-number-length-outside-bounds-rejected"
GROUP = "validation"
SERVICES = ["keyspacesstreams"]

MARK = [{"key": "sim2real", "value": CHECK}]


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetShardIterator yields a readable iterator at a shard's own starting sequence number,
    passes 21- and 48-character values on to the service, and refuses 20 or 49 characters with a
    ValidationException naming the length bound.

    Reference:
    https://docs.aws.amazon.com/keyspaces/latest/StreamsAPIReference/API_GetShardIterator.html
    """
    ks_client = ctx.client("keyspaces")
    streams = ctx.client("keyspacesstreams")
    # The SDK checks the minimum length itself; this client sends a shorter value to the service.
    unchecked = ctx.client("keyspacesstreams", config=Config(parameter_validation=False))

    keyspace = _cql_name(ctx, "sim2realsqks")
    table = _cql_name(ctx, "sim2realsqtb")
    ks_client.create_keyspace(keyspaceName=keyspace, tags=MARK)
    ctx.on_cleanup(lambda k=keyspace: _remove_keyspace(ks_client, k))
    _create_cdc_table(ks_client, keyspace, table)
    ctx.on_cleanup(lambda k=keyspace, t=table: _remove_table(ks_client, k, t))
    arn = _await_stream_arn(ctx, ks_client, keyspace, table)
    _assert_stream_arn(ctx, arn, keyspace, table)
    _await_stream_enabled(ctx, streams, arn)

    shard = streams.get_stream(streamArn=arn, maxResults=1)["shards"][0]
    shard_id = shard["shardId"]
    assert isinstance(shard_id, str) and 28 <= len(shard_id) <= 65, (
        f"a listed shard id of {len(shard_id)} characters is outside 28-65"
    )
    first = shard["sequenceNumberRange"]["startingSequenceNumber"]
    assert 21 <= len(first) <= 48 and first.isdigit(), (
        f"a starting sequence number of {len(first)} characters is not a 21-48 digit string"
    )

    def iterator_at(sequence, client=streams):
        return client.get_shard_iterator(
            streamArn=arn,
            shardId=shard_id,
            shardIteratorType="AT_SEQUENCE_NUMBER",
            sequenceNumber=sequence,
        )

    _read_open_shard(streams, iterator_at(first)["shardIterator"])

    # Lengths inside the bounds reach the service, which judges the value itself.
    for size in (21, 48):
        inside = _refusal(lambda n=size: iterator_at("1" * n))
        assert inside == ("ValidationException", "One or more parameter values were invalid"), (
            f"a {size}-digit sequence number the shard never issued: {inside!r}"
        )

    too_long = "1" * 49
    over = _refusal(lambda: iterator_at(too_long))
    assert over == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'sequenceNumber' failed to satisfy"
        " constraint: Member must have length less than or equal to 48",
    ), f"a 49-digit sequence number: {over!r}"

    too_short = "1" * 20
    under = _refusal(lambda: iterator_at(too_short, unchecked))
    assert under == (
        "ValidationException",
        f"1 validation error detected: Value '{too_short}' at 'sequenceNumber' failed to satisfy"
        " constraint: Member must have length greater than or equal to 21",
    ), f"a 20-digit sequence number: {under!r}"

    _read_open_shard(streams, iterator_at(first)["shardIterator"])


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: {sorted(answer)!r}")


def _cql_name(ctx, prefix):
    return re.sub(r"[^a-z0-9]", "", ctx.unique_name(prefix).lower())[:48]


def _create_cdc_table(ks_client, keyspace, table):
    # A keyspace created a moment ago can still be unknown to CreateTable.
    for attempt in range(8):
        try:
            ks_client.create_table(
                keyspaceName=keyspace,
                tableName=table,
                schemaDefinition={
                    "allColumns": [{"name": "id", "type": "text"}],
                    "partitionKeys": [{"name": "id"}],
                },
                cdcSpecification={"status": "ENABLED", "viewType": "KEYS_ONLY"},
                tags=MARK,
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
            time.sleep(min(1.5 * 2**attempt, 15))


def _await_stream_arn(ctx, ks_client, keyspace, table):
    """The table's latest stream ARN once the table is ACTIVE with CDC on."""
    deadline = time.monotonic() + max(30.0, min(300.0, (ctx.time_left() or 600.0) - 120.0))
    status = None
    while True:
        try:
            desc = ks_client.get_table(keyspaceName=keyspace, tableName=table)
            status = desc["status"]
            if status == "ACTIVE" and desc.get("latestStreamArn"):
                return desc["latestStreamArn"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"table never became ACTIVE with a stream; last status {status!r}")
        time.sleep(2)


def _await_stream_enabled(ctx, streams, arn):
    deadline = time.monotonic() + max(30.0, min(180.0, (ctx.time_left() or 600.0) - 90.0))
    state = None
    while True:
        try:
            state = streams.get_stream(streamArn=arn)["streamStatus"]
        except ClientError as exc:
            # A stream ARN the table just reported can be unknown to the stream API for a moment.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if state == "ENABLED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {state!r}")
        time.sleep(2)


def _assert_stream_arn(ctx, arn, keyspace, table):
    """The stream ARN GetTable reports names this Region, account, keyspace and table."""
    form = (
        rf"arn:[^:]+:cassandra:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
        rf":/keyspace/{keyspace}/table/{table}/stream/.+"
    )
    assert isinstance(arn, str) and re.fullmatch(form, arn), (
        f"latestStreamArn {arn!r} is not this table's stream ARN"
    )


def _read_open_shard(streams, iterator):
    """GetRecords through ``iterator``, which an open shard answers with a next iterator."""
    assert isinstance(iterator, str) and 1 <= len(iterator) <= 4096, (
        f"a shard iterator of {len(iterator) if isinstance(iterator, str) else iterator!r} chars"
    )
    read = streams.get_records(shardIterator=iterator)
    assert isinstance(read["changeRecords"], list), f"GetRecords answered {sorted(read)!r}"
    following = read.get("nextShardIterator")
    assert isinstance(following, str) and 1 <= len(following) <= 4096, (
        f"GetRecords on an open shard returned nextShardIterator {following!r}"
    )


def _remove_table(ks_client, keyspace, table):
    # DeleteTable answers ConflictException while the table is still being created.
    for attempt in range(9):
        try:
            ks_client.delete_table(keyspaceName=keyspace, tableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 8:
                raise
        time.sleep(min(2 * 2**attempt, 30))


def _remove_keyspace(ks_client, keyspace):
    # DeleteKeyspace answers ConflictException while a table in it is still deleting.
    for attempt in range(9):
        try:
            ks_client.delete_keyspace(keyspaceName=keyspace)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 8:
                raise
        time.sleep(min(2 * 2**attempt, 30))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
