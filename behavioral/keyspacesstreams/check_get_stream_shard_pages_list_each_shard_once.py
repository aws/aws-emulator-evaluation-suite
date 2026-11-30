"""get-stream-shard-pages-list-each-shard-once."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "get-stream-shard-pages-list-each-shard-once"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]

LABEL = [{"key": "sim2real", "value": CHECK}]
SHARD_ID_FORM = r"shardId-\d+-[0-9a-f]+"
LABEL_FORM = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetStream paging by 1 and by 3 lists every shard of the unpaged answer exactly once,
    only the last page lacks nextToken, and a page token replayed returns the same page."""
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    keyspace = _keyspace(ctx, kc)
    table = _cdc_table(ctx, kc, keyspace)
    arn = _stream_arn_once_enabled(ctx, kc, keyspace, table)
    whole = _enabled_stream(kss, arn)
    assert "nextToken" not in whole, "an unpaged GetStream of a new stream carried a nextToken"
    expected = sorted(s["shardId"] for s in whole["shards"])
    assert len(expected) >= 4, f"want at least 4 shards to page by 3, got {len(expected)}"
    malformed = [sid for sid in expected if not re.fullmatch(SHARD_ID_FORM, sid)]
    assert not malformed, f"{len(malformed)} of {len(expected)} shard ids are not shardId-<n>-<hex>"

    for size in (1, 3):
        pages = _walk(kss, arn, size)
        listed = [sid for page in pages for sid in page["ids"]]
        assert sorted(listed) == expected, (
            f"maxResults={size}: pages listed {len(listed)} ids ({len(set(listed))} distinct), "
            f"want the {len(expected)} shards exactly once"
        )
        sizes = [len(page["ids"]) for page in pages]
        assert all(n == size for n in sizes[:-1]) and 1 <= sizes[-1] <= size, (
            f"maxResults={size}: page sizes {sizes!r}"
        )
        flags = [page["token"] is not None for page in pages]
        assert flags == [True] * (len(pages) - 1) + [False], (
            f"maxResults={size}: nextToken present per page {flags!r}"
        )

    token = kss.get_stream(streamArn=arn, maxResults=1)["nextToken"]
    once = kss.get_stream(streamArn=arn, maxResults=1, nextToken=token)
    again = kss.get_stream(streamArn=arn, maxResults=1, nextToken=token)
    assert once["shards"] == again["shards"], "the same page token returned different shards"


def _walk(kss, arn, size):
    """Every page of GetStream at ``size`` shards per page, as ids and the token it carried."""
    pages = []
    token = None
    while len(pages) < 30:
        kwargs = {"streamArn": arn, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        resp = kss.get_stream(**kwargs)
        token = resp.get("nextToken")
        pages.append({"ids": [s["shardId"] for s in resp["shards"]], "token": token})
        if token is None:
            return pages
    raise AssertionError(f"maxResults={size}: still paging after 30 pages")


def _ident(ctx, prefix):
    return re.sub(r"[^a-zA-Z0-9_]", "", ctx.unique_name(prefix))[:48]


def _keyspace(ctx, kc):
    name = _ident(ctx, "sim2realspo")
    kc.create_keyspace(keyspaceName=name, tags=LABEL)
    ctx.on_cleanup(lambda: _drop_keyspace(kc, name))
    return name


def _cdc_table(ctx, kc, keyspace):
    name = _ident(ctx, "sim2realspot")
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
