"""get-stream-max-results-outside-one-to-hundred-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.config import Config
from botocore.exceptions import ClientError

CHECK = "get-stream-max-results-outside-one-to-hundred-rejected"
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
    """GetStream pages a stream's shards with maxResults of 1 and of 100, the documented bounds,
    and refuses 0 and 101 with a ValidationException naming the violated bound.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/StreamsAPIReference/API_GetStream.html
    """
    ks_client = ctx.client("keyspaces")
    streams = ctx.client("keyspacesstreams")
    # The SDK checks the lower bound itself; this client sends 0 so the service answers it.
    unchecked = ctx.client("keyspacesstreams", config=Config(parameter_validation=False))

    keyspace = _cql_name(ctx, "sim2realmxks")
    table = _cql_name(ctx, "sim2realmxtb")
    ks_client.create_keyspace(keyspaceName=keyspace, tags=MARK)
    ctx.on_cleanup(lambda k=keyspace: _remove_keyspace(ks_client, k))
    _create_cdc_table(ks_client, keyspace, table)
    ctx.on_cleanup(lambda k=keyspace, t=table: _remove_table(ks_client, k, t))
    arn = _await_stream_arn(ctx, ks_client, keyspace, table)
    _assert_stream_arn(ctx, arn, keyspace, table)
    _await_stream_enabled(ctx, streams, arn)

    every_shard = _all_shard_ids(ctx, streams, arn)
    assert every_shard, "an enabled stream listed no shards"
    assert len(every_shard) <= 100, f"a new stream listed {len(every_shard)} shards"

    at_top = streams.get_stream(streamArn=arn, maxResults=100)
    top_ids = {s["shardId"] for s in at_top["shards"]}
    assert top_ids == every_shard, (
        f"maxResults=100 returned {len(top_ids)} shards, the stream holds {len(every_shard)}"
    )
    assert "nextToken" not in at_top, "maxResults=100 over every shard still returned a nextToken"

    at_bottom = streams.get_stream(streamArn=arn, maxResults=1)
    bottom_ids = [s["shardId"] for s in at_bottom["shards"]]
    assert len(bottom_ids) == 1 and bottom_ids[0] in every_shard, (
        f"maxResults=1 returned {len(bottom_ids)} shards, not one of the stream's"
    )

    over = _refusal(lambda: streams.get_stream(streamArn=arn, maxResults=101))
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '101' at 'maxResults' failed to satisfy constraint:"
        " Member must have value less than or equal to 100",
    ), f"maxResults=101: {over!r}"

    under = _refusal(lambda: unchecked.get_stream(streamArn=arn, maxResults=0))
    assert under == (
        "ValidationException",
        "1 validation error detected: Value '0' at 'maxResults' failed to satisfy constraint:"
        " Member must have value greater than or equal to 1",
    ), f"maxResults=0: {under!r}"

    again = {s["shardId"] for s in streams.get_stream(streamArn=arn, maxResults=100)["shards"]}
    assert again == every_shard, (
        f"after the refusals maxResults=100 returned {len(again)} of {len(every_shard)} shards"
    )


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
