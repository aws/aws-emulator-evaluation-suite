"""list-streams-lists-new-stream-after-cdc-reenabled."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-streams-lists-new-stream-after-cdc-reenabled"
GROUP = "data-plane"
SERVICES = ["keyspacesstreams"]

LABEL = [{"key": "sim2real", "value": CHECK}]
LABEL_FORM = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}"


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Re-enabling CDC on a table opens a new stream with the new view type: ListStreams for the
    table lists both, the old one stays DISABLED with every shard closed."""
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    keyspace = _keyspace(ctx, kc)
    table = _cdc_table(ctx, kc, keyspace)
    old_arn = _stream_arn_once_enabled(ctx, kc, keyspace, table)
    old_label = _enabled_stream(kss, old_arn)["streamLabel"]
    assert old_label == _stream_label_of(ctx, old_arn, keyspace, table), (
        "GetStream streamLabel is not the label its stream ARN ends with"
    )

    kc.update_table(keyspaceName=keyspace, tableName=table, cdcSpecification={"status": "DISABLED"})
    _cdc_settled(kc, keyspace, table, "DISABLED")
    kc.update_table(
        keyspaceName=keyspace,
        tableName=table,
        cdcSpecification={"status": "ENABLED", "viewType": "NEW_IMAGE"},
    )
    new_arn = _cdc_settled(kc, keyspace, table, "ENABLED")["latestStreamArn"]
    new_label = _stream_label_of(ctx, new_arn, keyspace, table)
    assert new_arn != old_arn, "re-enabling CDC kept the previous stream as latestStreamArn"

    listed = _listed_until(kss, keyspace, table, {old_arn, new_arn})
    arns = [row["streamArn"] for row in listed]
    assert sorted(arns) == sorted([old_arn, new_arn]), (
        f"table listing has {len(arns)} rows ({len(set(arns))} distinct), want the two streams once"
    )
    labels = {row["streamArn"]: row["streamLabel"] for row in listed}
    assert labels[old_arn] == old_label, f"old stream label {labels[old_arn]!r} != {old_label!r}"
    assert labels[new_arn] == new_label, "new stream listed under a label its ARN does not end with"
    assert new_label != old_label, "the new stream reused the old stream's label"

    new = _enabled_stream(kss, new_arn)
    assert new["streamViewType"] == "NEW_IMAGE", f"new stream view {new['streamViewType']!r}"
    old = _stream_in(kss, old_arn, "DISABLED")
    assert old["streamViewType"] == "KEYS_ONLY", f"old stream view {old['streamViewType']!r}"
    shards = _every_shard(kss, old_arn)
    open_shards = [
        s["shardId"] for s in shards if not s["sequenceNumberRange"].get("endingSequenceNumber")
    ]
    assert shards and not open_shards, (
        f"disabled stream: {len(open_shards)} of {len(shards)} shards still open"
    )


def _cdc_settled(kc, keyspace, table, status):
    deadline = time.monotonic() + 300
    pause = 2.0
    last = None
    while time.monotonic() < deadline:
        last = kc.get_table(keyspaceName=keyspace, tableName=table)
        cdc = last.get("cdcSpecification", {})
        if last["status"] == "ACTIVE" and cdc.get("status") == status:
            return last
        time.sleep(pause)
        pause = min(pause * 1.5, 10)
    raise AssertionError(f"table CDC never settled at {status}; last {last and last['status']!r}")


def _listed_until(kss, keyspace, table, want):
    """Every ListStreams row for the table, polled until each ARN in ``want`` is listed."""
    deadline = time.monotonic() + 120
    pause = 2.0
    while True:
        rows, token = [], None
        for _ in range(10):
            kwargs = {"keyspaceName": keyspace, "tableName": table}
            if token:
                kwargs["nextToken"] = token
            resp = kss.list_streams(**kwargs)
            rows.extend(resp["streams"])
            token = resp.get("nextToken")
            if not token:
                break
        if want <= {row["streamArn"] for row in rows} or time.monotonic() > deadline:
            return rows
        time.sleep(pause)
        pause = min(pause * 1.5, 10)


def _stream_in(kss, arn, status):
    deadline = time.monotonic() + 180
    pause = 2.0
    while True:
        stream = kss.get_stream(streamArn=arn)
        if stream["streamStatus"] == status:
            return stream
        if time.monotonic() > deadline:
            raise AssertionError(f"stream stayed {stream['streamStatus']!r}, want {status}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10)


def _every_shard(kss, arn):
    """Every shard of the stream across all GetStream pages."""
    shards, token = [], None
    for _ in range(30):
        kwargs = {"streamArn": arn}
        if token:
            kwargs["nextToken"] = token
        resp = kss.get_stream(**kwargs)
        shards.extend(resp["shards"])
        token = resp.get("nextToken")
        if not token:
            return shards
    raise AssertionError("GetStream of the disabled stream still paging after 30 pages")


def _ident(ctx, prefix):
    return re.sub(r"[^a-zA-Z0-9_]", "", ctx.unique_name(prefix))[:48]


def _keyspace(ctx, kc):
    name = _ident(ctx, "sim2realren")
    kc.create_keyspace(keyspaceName=name, tags=LABEL)
    ctx.on_cleanup(lambda: _drop_keyspace(kc, name))
    return name


def _cdc_table(ctx, kc, keyspace, view="KEYS_ONLY"):
    name = _ident(ctx, "sim2realrent")
    spec = {
        "keyspaceName": keyspace,
        "tableName": name,
        "schemaDefinition": {
            "allColumns": [{"name": "k", "type": "text"}],
            "partitionKeys": [{"name": "k"}],
        },
        "capacitySpecification": {"throughputMode": "PAY_PER_REQUEST"},
        "cdcSpecification": {"status": "ENABLED", "viewType": view},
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
