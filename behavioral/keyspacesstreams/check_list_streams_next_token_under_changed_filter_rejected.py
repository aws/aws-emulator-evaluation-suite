"""list-streams-next-token-under-changed-filter-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "list-streams-next-token-under-changed-filter-rejected"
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
    """A ListStreams token is bound to the filter that issued it: a changed or dropped filter is
    refused, while the same filter with a different maxResults finishes the listing."""
    kc = ctx.client("keyspaces")
    kss = ctx.client("keyspacesstreams")
    keyspace = _keyspace(ctx, kc)
    table_a = _cdc_table(ctx, kc, keyspace)
    table_b = _cdc_table(ctx, kc, keyspace)
    own = {
        _stream_arn_once_enabled(ctx, kc, keyspace, table_a),
        _stream_arn_once_enabled(ctx, kc, keyspace, table_b),
    }
    assert len(own) == 2, "two tables' CDC streams share one stream ARN"

    first = kss.list_streams(keyspaceName=keyspace, maxResults=1)
    assert len(first["streams"]) == 1, f"maxResults=1 returned {len(first['streams'])} streams"
    token = first.get("nextToken")
    assert token, "page 1 of two streams with maxResults=1 carried no nextToken"

    got = _refusal(
        lambda: kss.list_streams(keyspaceName=keyspace, tableName=table_a, nextToken=token)
    )
    assert got == ("ValidationException", FILTER_CHANGED), f"added tableName: got {got!r}"
    got = _refusal(lambda: kss.list_streams(nextToken=token))
    assert got == ("ValidationException", FILTER_CHANGED), f"dropped keyspaceName: got {got!r}"

    rest = kss.list_streams(keyspaceName=keyspace, maxResults=5, nextToken=token)
    arns = [s["streamArn"] for s in first["streams"] + rest["streams"]]
    assert len(arns) == len(set(arns)), f"a stream was listed twice across pages: {len(arns)} rows"
    assert set(arns) == own, f"pages listed {len(set(arns))} streams, want this keyspace's two"
    assert "nextToken" not in rest, "the last page of the keyspace still carried a nextToken"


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
    name = _ident(ctx, "sim2realcfr")
    kc.create_keyspace(keyspaceName=name, tags=LABEL)
    ctx.on_cleanup(lambda: _drop_keyspace(kc, name))
    return name


def _cdc_table(ctx, kc, keyspace):
    name = _ident(ctx, "sim2realcfrt")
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
