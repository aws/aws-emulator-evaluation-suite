"""s3t-two-sibling-tables-hold-opposite-compaction-statuses."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-two-sibling-tables-hold-opposite-compaction-statuses"
GROUP = "s3tables-maintenance-config"
SERVICES = ["s3tables"]

#: The Iceberg schema the table declares, passed as an SDK argument.
_SCHEMA = {
    "iceberg": {
        "schema": {
            "fields": [
                {"name": "user_id", "type": "string", "required": True},
                {"name": "event_type", "type": "string", "required": True},
                {"name": "event_timestamp", "type": "long", "required": True},
                {"name": "session_id", "type": "string", "required": False},
            ]
        }
    }
}

def _paginate(client, op, key, **kwargs):
    """Every page of a list op; a single page is never the whole answer."""
    out, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = getattr(client, op)(**kwargs, **extra)
        out.extend(page.get(key) or [])
        token = page.get("continuationToken")
        if not token:
            return out


def _drain_and_delete(ctx, arn):
    """Teardown for one table bucket: empty it, then delete it.

    S3 Tables refuses to delete a non-empty bucket or namespace, so the single registration walks
    the children. Registered immediately after the bucket is created, so nothing it owns can
    outlive a failing assertion.
    """

    def _cleanup() -> None:
        s3t = ctx.client("s3tables")
        for table in _paginate(s3t, "list_tables", "tables", tableBucketARN=arn):
            s3t.delete_table(
                tableBucketARN=arn, namespace=table["namespace"][0], name=table["name"]
            )
        for ns in _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn):
            s3t.delete_namespace(tableBucketARN=arn, namespace=ns["namespace"][0])
        s3t.delete_table_bucket(tableBucketARN=arn)

    return _cleanup


def _settle(fetch, expected, what, *, deadline_s=60.0, interval_s=1.0):
    """Poll a listing to an expected cardinality, then return its rows.

    S3 Tables listings are eventually consistent: ListTables can return an empty page for a second
    after CreateTable returned its ARN, so asserting the first read is a race against the service
    rather than a fidelity claim. The deadline is bounded, so a genuinely wrong count still fails
    and the message quotes what was there.
    """
    deadline = time.monotonic() + deadline_s
    while True:
        rows = fetch()
        if len(rows) == expected:
            return rows
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{what}: the listing settled at {len(rows)} rows after {deadline_s}s, expected "
                f"{expected}: {rows!r}"
            )
        time.sleep(interval_s)

def _rest(ctx, method, path, *, body=None, query=""):
    """One SigV4-signed Iceberg REST request against the target's own s3tables endpoint.

    The catalog is a plain HTTP API nested under the service endpoint rather than an AWS-API
    operation, so there is no SDK client for it. The base URL is read off the boto3 client, never
    written as a literal, so the same code addresses an emulator.
    """
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    client = ctx.client("s3tables")
    base = client.meta.endpoint_url.rstrip("/") + "/iceberg"
    url = base + path + (("?" + query) if query else "")
    data = json.dumps(body).encode() if body is not None else None
    request = AWSRequest(
        method=method,
        url=url,
        data=data,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    SigV4Auth(
        client._request_signer._credentials,
        client.meta.service_model.signing_name,
        client.meta.region_name,
    ).add_auth(request)
    prepared = request.prepare()
    sent = urllib.request.Request(
        prepared.url, data=data, method=method, headers=dict(prepared.headers)
    )
    try:
        with urllib.request.urlopen(sent, timeout=60) as response:
            raw = response.read().decode() or "{}"
            return response.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"_unparsed": raw[:400]}


@tags("axis:happy-path", "concern:representation", "concern:data-plane", "plane:control", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """Two tables in one namespace hold OPPOSITE compaction statuses at the same time, proving the
    maintenance record is per-table rather than per-bucket; the disabled table's strategy and
    settings stay readable underneath its disabled status instead of being cleared.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real:managed": "true"})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    with_sort = "user_events_with_sort_compaction"
    without = "user_events_without_compaction"
    for table in (with_sort, without):
        s3t.create_table(
            tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG",
            metadata=_SCHEMA, tags={"sim2real:managed": "true"},
        )

    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{with_sort}"
    status, loaded = _rest(ctx, "GET", path)
    assert status == 200, f"loading {with_sort!r} over the catalog returned HTTP {status}: {loaded!r}"
    source_ids = [f["id"] for f in loaded["metadata"]["schemas"][0]["fields"]
                  if f["name"] == "user_id"]
    assert len(source_ids) == 1, (
        f"expected one column named 'user_id', the schema has "
        f"{[f['name'] for f in loaded['metadata']['schemas'][0]['fields']]!r}"
    )
    status, committed = _rest(
        ctx,
        "POST",
        path,
        body={
            "identifier": {"namespace": [namespace], "name": with_sort},
            "requirements": [
                {"type": "assert-table-uuid", "uuid": loaded["metadata"]["table-uuid"]}
            ],
            "updates": [
                {
                    "action": "add-sort-order",
                    "sort-order": {
                        "order-id": 1,
                        "fields": [
                            {
                                "source-id": source_ids[0],
                                "transform": "identity",
                                "direction": "asc",
                                "null-order": "nulls-first",
                            }
                        ],
                    },
                },
                {"action": "set-default-sort-order", "sort-order-id": -1},
            ],
        },
    )
    assert status == 200, f"committing the sort order returned HTTP {status}: {committed!r}"

    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=with_sort, type="icebergCompaction",
        value={"status": "enabled", "settings": {"icebergCompaction": {"strategy": "sort"}}},
    )
    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=without, type="icebergCompaction",
        value={"status": "disabled"},
    )

    sorted_cfg = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=with_sort
    )["configuration"]["icebergCompaction"]
    plain_cfg = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=without
    )["configuration"]["icebergCompaction"]

    assert sorted_cfg["status"] == "enabled", (
        f"{with_sort!r} reports compaction status {sorted_cfg['status']!r}, expected 'enabled'"
    )
    assert plain_cfg["status"] == "disabled", (
        f"{without!r} reports compaction status {plain_cfg['status']!r}, expected 'disabled'. The "
        f"two tables were configured in one namespace and must not share a record"
    )
    assert "status" not in sorted_cfg["settings"], (
        f"`status` turned up inside `settings` as {sorted_cfg['settings']!r}; the enabled flag is "
        f"a sibling of settings, and a reader looking in the wrong place sees no status at all"
    )
    assert sorted_cfg["settings"]["icebergCompaction"]["strategy"] == "sort", (
        f"{with_sort!r} reports strategy "
        f"{sorted_cfg['settings']['icebergCompaction']['strategy']!r} at "
        f"settings.icebergCompaction.strategy, expected the 'sort' that was sent"
    )
    assert plain_cfg["settings"]["icebergCompaction"]["strategy"] == "auto", (
        f"the disabled table reports strategy "
        f"{plain_cfg['settings']['icebergCompaction']['strategy']!r}; disabling compaction must "
        f"leave the default settings readable rather than clearing them"
    )
    assert plain_cfg["settings"]["icebergCompaction"]["targetFileSizeMB"] == 512, (
        f"the disabled table reports targetFileSizeMB "
        f"{plain_cfg['settings']['icebergCompaction']['targetFileSizeMB']!r}, expected the "
        f"untouched 512 default"
    )

    present = _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        2,
        "ListTables after the task's two tables were created",
    )
    assert len(present) == 2, (
        f"the bucket holds {len(present)} tables: {[t['name'] for t in present]!r}. The task "
        f"creates exactly two"
    )
    assert sorted(t["name"] for t in present) == sorted([with_sort, without]), (
        f"the bucket holds {sorted(t['name'] for t in present)!r}, expected "
        f"{sorted([with_sort, without])!r}"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
