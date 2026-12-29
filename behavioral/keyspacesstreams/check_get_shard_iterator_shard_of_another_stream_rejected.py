"""get-shard-iterator-shard-of-another-stream-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-shard-iterator-shard-of-another-stream-rejected"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]

MARK = [{"key": "sim2real", "value": CHECK}]
EXPECTED = ("ResourceNotFoundException", "Requested resource not found")
STREAM_LABEL = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}"
SHARD_ID = r"shardId-\d+-[0-9a-f]+"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GetShardIterator refuses a real shard of one table's stream when named under another
    table's stream ARN, while each shard under its own stream yields a readable iterator."""
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    space = _name(ctx, "sim2realxsk")
    kc.create_keyspace(keyspaceName=space, tags=MARK)
    ctx.on_cleanup(lambda: _remove_keyspace(kc, space))
    left = _name(ctx, "sim2realxsl")
    _create_cdc_table(kc, space, left)
    ctx.on_cleanup(lambda: _remove_table(kc, space, left))
    right = _name(ctx, "sim2realxsr")
    _create_cdc_table(kc, space, right)
    ctx.on_cleanup(lambda: _remove_table(kc, space, right))
    left_arn = _await_stream(ctx, kc, kss, space, left)
    right_arn = _await_stream(ctx, kc, kss, space, right)
    assert left_arn != right_arn, "two tables reported one stream ARN"

    left_shards = {
        _checked_shard(s["shardId"]) for s in kss.get_stream(streamArn=left_arn)["shards"]
    }
    right_shards = {
        _checked_shard(s["shardId"]) for s in kss.get_stream(streamArn=right_arn)["shards"]
    }
    assert left_shards and right_shards, (
        f"shard counts left={len(left_shards)} right={len(right_shards)}; want both non-empty"
    )
    assert not left_shards & right_shards, "the two streams list a shard id in common"
    foreign = sorted(right_shards)[0]
    own = sorted(left_shards)[0]

    for arn, shard in ((left_arn, own), (right_arn, foreign)):
        it = kss.get_shard_iterator(streamArn=arn, shardId=shard, shardIteratorType="TRIM_HORIZON")
        batch = kss.get_records(shardIterator=_checked_iterator(it["shardIterator"]))
        assert batch["changeRecords"] == [], (
            f"a table nobody wrote to returned {len(batch['changeRecords'])} change records"
        )

    got = _refusal(
        lambda: kss.get_shard_iterator(
            streamArn=left_arn, shardId=foreign, shardIteratorType="TRIM_HORIZON"
        )
    )
    assert got == EXPECTED, f"the other stream's shard under this stream's ARN: {got!r}"

    again = kss.get_shard_iterator(
        streamArn=right_arn, shardId=foreign, shardIteratorType="TRIM_HORIZON"
    )
    _checked_iterator(again["shardIterator"])


def _checked_arn(ctx, arn, space, table):
    """``arn``, asserted to be the stream ARN of ``space``.``table`` in this Region and account."""
    head = f":cassandra:{ctx.region}:{ctx.account}:/keyspace/{space}/table/{table}/stream/"
    partition, sep, label = (arn if isinstance(arn, str) else "").partition(head)
    assert sep and re.fullmatch(r"arn:aws(-[a-z]+)*", partition), (
        f"latestStreamArn of length {len(arn or '')} does not name this table's stream"
    )
    assert re.fullmatch(STREAM_LABEL, label), f"the stream ARN ends in label {label!r}"
    return arn


def _checked_shard(shard_id):
    """``shard_id``, asserted to be a shardId-<digits>-<hex> id of 28 to 65 characters."""
    assert isinstance(shard_id, str) and 28 <= len(shard_id) <= 65, f"shard id {shard_id!r}"
    assert re.fullmatch(SHARD_ID, shard_id), f"shard id {shard_id!r} is not shardId-<n>-<hex>"
    return shard_id


def _checked_iterator(cursor):
    """``cursor``, asserted to be a shard iterator string of 1 to 4096 characters."""
    assert isinstance(cursor, str) and 1 <= len(cursor) <= 4096, (
        f"shard iterator {type(cursor).__name__} of length {len(cursor or '')}"
    )
    return cursor


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted: keys {sorted(answer)!r}")


def _name(ctx, prefix):
    """A unique keyspace or table name: letters, digits and underscores, at most 48."""
    return re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name(prefix))[:48]


def _create_cdc_table(kc, space, table):
    request = {
        "keyspaceName": space,
        "tableName": table,
        "schemaDefinition": {
            "allColumns": [{"name": "id", "type": "text"}, {"name": "body", "type": "text"}],
            "partitionKeys": [{"name": "id"}],
        },
        "cdcSpecification": {"status": "ENABLED", "viewType": "NEW_IMAGE"},
        "tags": MARK,
    }
    pause = 1.0
    for attempt in range(8):
        try:
            kc.create_table(**request)
            return
        except ClientError as exc:
            # CreateKeyspace returns before the keyspace is visible to CreateTable.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _await_stream(ctx, kc, kss, space, table):
    """The table's stream ARN once the table is ACTIVE and its stream reads ENABLED."""
    deadline = time.monotonic() + 300
    pause = 1.0
    seen = None
    while time.monotonic() < deadline:
        try:
            got = kc.get_table(keyspaceName=space, tableName=table)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            got = {}
        arn = got.get("latestStreamArn")
        seen = (got.get("status"), (got.get("cdcSpecification") or {}).get("status"))
        if seen == ("ACTIVE", "ENABLED") and arn:
            _checked_arn(ctx, arn, space, table)
            status = kss.get_stream(streamArn=arn)["streamStatus"]
            seen = seen + (status,)
            if status == "ENABLED":
                return arn
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)
    raise AssertionError(f"table and stream never both ready; last (table, cdc, stream) {seen!r}")


def _remove_table(kc, space, table):
    pause = 2.0
    for attempt in range(10):
        try:
            kc.delete_table(keyspaceName=space, tableName=table)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A table still CREATING or UPDATING refuses the delete until it settles.
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    _until_gone(lambda: kc.get_table(keyspaceName=space, tableName=table), f"table {table}")


def _remove_keyspace(kc, space):
    pause = 2.0
    for attempt in range(10):
        try:
            kc.delete_keyspace(keyspaceName=space)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)
    _until_gone(lambda: kc.get_keyspace(keyspaceName=space), f"keyspace {space}")


def _until_gone(read, what):
    deadline = time.monotonic() + 240
    while time.monotonic() < deadline:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"{what} still readable after its delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
