"""get-stream-next-token-of-other-request-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-stream-next-token-of-other-request-rejected"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]

LABEL = [{"key": "sim2real", "value": CHECK}]
LABEL_FORM = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}"
FILTER_CHANGED = (
    "The same filtering request parameters used in the initial pagination request are required"
    " to all subsequent pagination requests except for maxResults."
)

@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetStream refuses a genuine token issued for another stream or by ListStreams, and that
    token still continues the stream it was issued for."""
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    keyspace = _keyspace(ctx, kc)
    table_a = _cdc_table(ctx, kc, keyspace)
    table_b = _cdc_table(ctx, kc, keyspace)
    arn_a = _stream_arn_once_enabled(ctx, kc, keyspace, table_a)
    arn_b = _stream_arn_once_enabled(ctx, kc, keyspace, table_b)
    assert arn_a != arn_b, "two tables' CDC streams share one stream ARN"
    shards_a = {s["shardId"] for s in _enabled_stream(kss, arn_a)["shards"]}
    shards_b = {s["shardId"] for s in _enabled_stream(kss, arn_b)["shards"]}
    assert not shards_a & shards_b, "two tables' streams share a shard id"

    page_a = kss.get_stream(streamArn=arn_a, maxResults=1)
    token_a = page_a.get("nextToken")
    assert token_a, f"page 1 of {len(shards_a)} shards with maxResults=1 carried no nextToken"
    listed = kss.list_streams(keyspaceName=keyspace, maxResults=1)
    list_token = listed.get("nextToken")
    assert list_token, f"page 1 of two streams with maxResults=1 carried no nextToken: {listed!r}"

    got = _refusal(lambda: kss.get_stream(streamArn=arn_b, maxResults=1, nextToken=token_a))
    assert got == ("ValidationException", FILTER_CHANGED), f"other stream's token: got {got!r}"
    got = _refusal(lambda: kss.get_stream(streamArn=arn_a, maxResults=1, nextToken=list_token))
    assert got == ("ValidationException", FILTER_CHANGED), f"ListStreams token: got {got!r}"

    own_b = kss.get_stream(streamArn=arn_b, maxResults=1)
    assert own_b["shards"][0]["shardId"] in shards_b, "stream B's own first page left its shards"
    resumed = kss.get_stream(streamArn=arn_a, maxResults=1, nextToken=token_a)
    next_id = resumed["shards"][0]["shardId"]
    assert next_id in shards_a, "the token resumed outside stream A's shards"
    assert next_id != page_a["shards"][0]["shardId"], "the token repeated stream A's page 1 shard"


def _refusal(call):
    """(code, message) of the refusal ``call`` must raise; an acceptance fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"request was accepted: {sorted(resp)!r}")


def _ident(ctx, prefix):
    return re.sub(r"[^a-zA-Z0-9_]", "", ctx.unique_name(prefix))[:48]


def _keyspace(ctx, kc):
    name = _ident(ctx, "sim2realgxr")
    kc.create_keyspace(keyspaceName=name, tags=LABEL)
    ctx.on_cleanup(lambda: _drop_keyspace(kc, name))
    return name


def _cdc_table(ctx, kc, keyspace):
    name = _ident(ctx, "sim2realgxrt")
    spec = {
        "keyspaceName": keyspace,
        "tableName": name,
        "schemaDefinition": {
            "allColumns": [{"name": "k", "type": "text"}],
            "partitionKeys": [{"name": "k"}],
        },
        "capacitySpecification": {"throughputMode": "PAY_PER_REQUEST"},
        "cdcSpecification": {"status": "ENABLED", "viewType": "KEYS_ONLY"},
        "tags": LABEL,
    }
    # A keyspace just created can be unknown to CreateTable for a few seconds.
    for attempt in range(10):
        try:
            kc.create_table(**spec)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _drop_table(kc, keyspace, name))
    return name


def _stream_label_of(ctx, arn, keyspace, table):
    """The label of ``arn``, asserted to be this table's stream ARN in this account and Region."""
    form = (
        rf"arn:aws[a-z-]*:cassandra:{re.escape(ctx.region)}:{re.escape(str(ctx.account))}:"
        rf"/keyspace/{re.escape(keyspace)}/table/{re.escape(table)}/stream/({LABEL_FORM})"
    )
    found = re.fullmatch(form, arn or "")
    assert found, f"stream ARN of length {len(arn or '')} is not this table's stream ARN form"
    return found.group(1)


def _stream_arn_once_enabled(ctx, kc, keyspace, table):
    deadline = time.monotonic() + 300
    pause = 2.0
    last = None
    while time.monotonic() < deadline:
        try:
            last = kc.get_table(keyspaceName=keyspace, tableName=table)
        except ClientError as exc:
            # A table just created can read as unknown for a few seconds.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            last = None
        cdc = (last or {}).get("cdcSpecification", {})
        if last and last["status"] == "ACTIVE" and cdc.get("status") == "ENABLED":
            arn = last["latestStreamArn"]
            _stream_label_of(ctx, arn, keyspace, table)
            return arn
        time.sleep(pause)
        pause = min(pause * 1.5, 10)
    seen = last and last["status"]
    raise AssertionError(f"table never ACTIVE with CDC ENABLED; last status {seen!r}")


def _enabled_stream(kss, arn):
    deadline = time.monotonic() + 180
    pause = 2.0
    while True:
        stream = kss.get_stream(streamArn=arn)
        if stream["streamStatus"] == "ENABLED":
            return stream
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {stream['streamStatus']!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10)


def _drop_table(kc, keyspace, table):
    # A table still being created or altered refuses the delete with ConflictException.
    for attempt in range(10):
        try:
            kc.delete_table(keyspaceName=keyspace, tableName=table)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


def _drop_keyspace(kc, keyspace):
    # The keyspace delete is refused with ConflictException while a table under it is deleting.
    for attempt in range(10):
        try:
            kc.delete_keyspace(keyspaceName=keyspace)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
