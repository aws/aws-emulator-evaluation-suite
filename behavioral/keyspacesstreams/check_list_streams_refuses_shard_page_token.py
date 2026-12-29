"""list-streams-refuses-shard-page-token."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-streams-refuses-shard-page-token"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]

MARK = [{"key": "sim2real", "value": CHECK}]
OTHER_REQUEST = (
    "The same filtering request parameters used in the initial pagination request are required"
    " to all subsequent pagination requests except for maxResults."
)


@tags(
    "axis:rejection",
    "cap:c2",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """ListStreams accepts only a token a previous ListStreams issued: a live GetStream shard-page
    token is refused, while ListStreams' own token finishes the listing and GetStream's still pages.

    Reference: https://docs.aws.amazon.com/keyspaces/latest/StreamsAPIReference/API_ListStreams.html
    """
    ks = ctx.client("keyspaces")
    streams = ctx.client("keyspacesstreams")
    space = _new_keyspace(ctx, ks)
    first_table = _new_cdc_table(ctx, ks, space)
    second_table = _new_cdc_table(ctx, ks, space)
    first_arn = _await_stream_arn(ctx, ks, space, first_table)
    second_arn = _await_stream_arn(ctx, ks, space, second_table)
    mine = {first_arn, second_arn}
    assert len(mine) == 2, "the two tables reported one stream ARN between them"

    shard_ids = {s["shardId"] for s in _await_enabled(ctx, streams, first_arn)["shards"]}
    shard_page = streams.get_stream(streamArn=first_arn, maxResults=1)
    shard_token = shard_page.get("nextToken")
    assert shard_token, f"GetStream over {len(shard_ids)} shards at maxResults=1 gave no nextToken"

    got = _refused(
        lambda: streams.list_streams(keyspaceName=space, maxResults=1, nextToken=shard_token)
    )
    assert got == ("ValidationException", OTHER_REQUEST), f"shard-page token: got {got!r}"

    head = streams.list_streams(keyspaceName=space, maxResults=1)
    listed = [s["streamArn"] for s in head["streams"]]
    assert len(listed) == 1, f"ListStreams at maxResults=1 returned {len(listed)} streams"
    token = head.get("nextToken")
    assert token, "the first of two streams at maxResults=1 carried no nextToken"
    while token:
        assert (ctx.time_left() or 900.0) > 30, "ran out of time paging this keyspace's streams"
        page = streams.list_streams(keyspaceName=space, maxResults=1, nextToken=token)
        listed += [s["streamArn"] for s in page["streams"]]
        token = page.get("nextToken")
    assert len(listed) == len(set(listed)), f"a stream repeated across pages: {len(listed)} rows"
    assert set(listed) == mine, f"pages held {len(set(listed))} streams, not this keyspace's two"

    resumed = streams.get_stream(streamArn=first_arn, maxResults=1, nextToken=shard_token)
    after = [s["shardId"] for s in resumed["shards"]]
    assert len(after) == 1, f"the shard-page token resumed {len(after)} shards at maxResults=1"
    assert after[0] in shard_ids, "the shard-page token resumed outside the stream's own shards"
    assert after[0] != shard_page["shards"][0]["shardId"], "the token repeated the first shard"


def _refused(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the request succeeded with keys {sorted(resp)!r}")


def _cql_name(ctx, stem):
    return re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name(stem))[:48]


def _new_keyspace(ctx, ks):
    name = _cql_name(ctx, "sim2real_lsst")
    ks.create_keyspace(keyspaceName=name, tags=MARK)
    ctx.on_cleanup(lambda n=name: _remove(lambda: ks.delete_keyspace(keyspaceName=n)))
    return name


def _new_cdc_table(ctx, ks, space):
    name = _cql_name(ctx, "sim2real_lsst_t")
    request = {
        "keyspaceName": space,
        "tableName": name,
        "schemaDefinition": {
            "allColumns": [{"name": "pk", "type": "int"}, {"name": "v", "type": "text"}],
            "partitionKeys": [{"name": "pk"}],
        },
        "capacitySpecification": {"throughputMode": "PAY_PER_REQUEST"},
        "cdcSpecification": {"status": "ENABLED", "viewType": "NEW_IMAGE"},
        "tags": MARK,
    }
    # CreateTable can answer ResourceNotFoundException until a new keyspace is visible to it.
    pause = 1.0
    for attempt in range(8):
        try:
            ks.create_table(**request)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 7:
                raise
        time.sleep(pause)
        pause *= 2
    ctx.on_cleanup(
        lambda t=name: _remove(lambda: ks.delete_table(keyspaceName=space, tableName=t))
    )
    return name


def _await_stream_arn(ctx, ks, space, table):
    """The table's latest stream ARN once it is ACTIVE with CDC ENABLED."""
    state = None
    while (ctx.time_left() or 900.0) > 60:
        try:
            desc = ks.get_table(keyspaceName=space, tableName=table)
        except ClientError as exc:
            # A table just created may read as not found briefly.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            desc = {}
        state = desc.get("status")
        if state == "ACTIVE" and desc.get("cdcSpecification", {}).get("status") == "ENABLED":
            arn = desc.get("latestStreamArn", "")
            assert f"/keyspace/{space}/table/{table}/stream/" in arn, (
                f"latest stream ARN of length {len(arn)} does not name this table"
            )
            return arn
        time.sleep(2)
    raise AssertionError(f"table never became ACTIVE with CDC ENABLED; last status {state!r}")


def _await_enabled(ctx, streams, arn):
    status = None
    while (ctx.time_left() or 900.0) > 60:
        desc = streams.get_stream(streamArn=arn)
        status = desc["streamStatus"]
        if status == "ENABLED":
            return desc
        time.sleep(2)
    raise AssertionError(f"stream never reached ENABLED; last status {status!r}")


def _remove(delete):
    """Run ``delete`` until accepted; ConflictException waits out a create or a child's delete."""
    pause = 2.0
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
