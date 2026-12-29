"""get-shard-iterator-shard-id-length-outside-bounds-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "get-shard-iterator-shard-id-length-outside-bounds-rejected"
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
    """GetShardIterator passes a shardId of 28 or 65 characters to the stream lookup, which finds no
    such shard, and refuses 27 or 66 characters with a ValidationException naming the length bound.

    Reference:
    https://docs.aws.amazon.com/keyspaces/latest/StreamsAPIReference/API_GetShardIterator.html
    """
    ks_client = ctx.client("keyspaces")
    streams = ctx.client("keyspacesstreams")
    # The SDK checks the minimum length itself; this client sends a shorter value to the service.
    unchecked = ctx.client("keyspacesstreams", config=Config(parameter_validation=False))

    keyspace = _cql_name(ctx, "sim2realsiks")
    table = _cql_name(ctx, "sim2realsitb")
    ks_client.create_keyspace(keyspaceName=keyspace, tags=MARK)
    ctx.on_cleanup(lambda k=keyspace: _remove_keyspace(ks_client, k))
    _create_cdc_table(ks_client, keyspace, table)
    ctx.on_cleanup(lambda k=keyspace, t=table: _remove_table(ks_client, k, t))
    arn = _await_stream_arn(ctx, ks_client, keyspace, table)
    _assert_stream_arn(ctx, arn, keyspace, table)
    _await_stream_enabled(ctx, streams, arn)

    every_shard = _all_shard_ids(ctx, streams, arn)
    real_id = sorted(every_shard)[0]
    # Strictly inside the bounds, so the padded and truncated probes differ from this id.
    assert 28 < len(real_id) < 65, f"a listed shard id is {len(real_id)} characters long"

    def iterator_for(shard_id, client=streams):
        return client.get_shard_iterator(
            streamArn=arn, shardId=shard_id, shardIteratorType="TRIM_HORIZON"
        )

    _read_open_shard(streams, iterator_for(real_id)["shardIterator"])

    longest = real_id.ljust(65, "0")
    shortest = real_id[:28]
    assert longest not in every_shard and shortest not in every_shard, (
        "an in-bound probe shard id is one the stream lists"
    )
    at_max = _refusal(lambda: iterator_for(longest))
    assert at_max == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a 65-character shard id the stream does not hold: {at_max!r}"
    )

    too_long = real_id.ljust(66, "0")
    over = _refusal(lambda: iterator_for(too_long))
    assert over == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long}' at 'shardId' failed to satisfy"
        " constraint: Member must have length less than or equal to 65",
    ), f"a 66-character shard id: {over!r}"

    at_min = _refusal(lambda: iterator_for(shortest))
    assert at_min == ("ResourceNotFoundException", "Requested resource not found"), (
        f"a 28-character shard id the stream does not hold: {at_min!r}"
    )

    too_short = real_id[:27]
    under = _refusal(lambda: iterator_for(too_short, unchecked))
    assert under == (
        "ValidationException",
        f"1 validation error detected: Value '{too_short}' at 'shardId' failed to satisfy"
        " constraint: Member must have length greater than or equal to 28",
    ), f"a 27-character shard id: {under!r}"

    _read_open_shard(streams, iterator_for(real_id)["shardIterator"])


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


def _all_shard_ids(ctx, streams, arn):
    """Every shard id the stream lists, each within the documented 28-65 characters."""
    ids, token = set(), None
    while True:
        page = streams.get_stream(streamArn=arn, **({"nextToken": token} if token else {}))
        for shard in page["shards"]:
            shard_id = shard["shardId"]
            assert isinstance(shard_id, str) and 28 <= len(shard_id) <= 65, (
                f"a listed shard id of {len(shard_id)} characters is outside 28-65"
            )
            ids.add(shard_id)
        token = page.get("nextToken")
        if not token:
            assert ids, "an enabled stream listed no shards"
            return ids
        if (ctx.time_left() or 600.0) < 60:
            raise AssertionError(f"shard pages still continuing after {len(ids)} shards")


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
