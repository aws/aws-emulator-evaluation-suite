"""s3t-rebuilding-the-estate-converges-to-the-same-table-state."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-rebuilding-the-estate-converges-to-the-same-table-state"
GROUP = "environment-fidelity"
SERVICES = ["s3tables"]

_SIM2REAL_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}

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
    """Every page of a list op, since a single page is never the full answer."""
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
    operation, so there is no SDK client for it. The base URL is read off the boto3 client rather
    than written as a literal, so the request always targets the same endpoint under test.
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


@tags("axis:happy-path", "concern:representation", "concern:e2e", "plane:control", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """Deleting the estate's tables and namespace, then rebuilding them in the same bucket, converges
    on the same namespace record, table names, schema and maintenance config while every minted
    identity — namespace id, table ARN, warehouse location — comes back new, not resurrected.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags=_SIM2REAL_TAGS)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    tables = ("user_events_with_sort_compaction", "user_events_without_compaction")
    prefix = urllib.parse.quote(arn, safe="")

    def _build():
        s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
        built = {}
        for table in tables:
            created = s3t.create_table(
                tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG",
                metadata=_SCHEMA, tags=_SIM2REAL_TAGS,
            )
            s3t.put_table_maintenance_configuration(
                tableBucketARN=arn, namespace=namespace, name=table,
                type="icebergCompaction",
                value={"status": "disabled"} if table.endswith("without_compaction") else {
                    "status": "enabled",
                    "settings": {"icebergCompaction": {"targetFileSizeMB": 256}},
                },
            )
            status, loaded = _rest(
                ctx, "GET", f"/v1/{prefix}/namespaces/{namespace}/tables/{table}"
            )
            assert status == 200, (
                f"loading {table!r} over the catalog returned HTTP {status}: {loaded!r}"
            )
            built[table] = {
                "arn": created["tableARN"],
                "warehouse": loaded["metadata"]["location"],
                "schema": loaded["metadata"]["schemas"],
                "maintenance": s3t.get_table_maintenance_configuration(
                    tableBucketARN=arn, namespace=namespace, name=table
                )["configuration"],
            }
        built["_namespace"] = {
            k: v for k, v in
            s3t.get_namespace(tableBucketARN=arn, namespace=namespace).items()
            if k not in ("ResponseMetadata", "createdAt", "namespaceId")
        }
        built["_namespace_id"] = s3t.get_namespace(
            tableBucketARN=arn, namespace=namespace
        )["namespaceId"]
        return built

    def _teardown():
        for table in _paginate(s3t, "list_tables", "tables", tableBucketARN=arn):
            s3t.delete_table(
                tableBucketARN=arn, namespace=table["namespace"][0], name=table["name"]
            )
        s3t.delete_namespace(tableBucketARN=arn, namespace=namespace)

    first = _build()
    assert sorted(
        t["name"] for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            len(tables),
            "ListTables after the first build",
        )
    ) == sorted(tables), (
        "the first build did not leave exactly the two tables the task creates"
    )

    _teardown()
    assert _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        0,
        "ListTables after the teardown",
    ) == [], (
        "the teardown left tables behind, so the rebuild below would not be a rebuild"
    )
    assert _settle(
        lambda: _paginate(s3t, "list_namespaces", "namespaces", tableBucketARN=arn),
        0,
        "ListNamespaces after the teardown",
    ) == [], (
        "the teardown left the namespace behind"
    )

    second = _build()

    assert sorted(
        t["name"] for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            len(tables),
            "ListTables after the rebuild",
        )
    ) == sorted(tables), (
        "the rebuild did not leave exactly the two tables, so the reconstruction is not idempotent"
    )
    assert second["_namespace"] == first["_namespace"], (
        f"the rebuilt namespace record reads {second['_namespace']!r}, expected the first build's "
        f"{first['_namespace']!r}"
    )
    assert second["_namespace_id"] != first["_namespace_id"], (
        f"the rebuilt namespace reports id {second['_namespace_id']!r}, the same as the deleted "
        f"one; a re-created namespace is a new resource and must carry a new id"
    )
    for table in tables:
        assert second[table]["schema"] == first[table]["schema"], (
            f"the rebuilt {table!r} carries schema {second[table]['schema']!r}, expected the first "
            f"build's {first[table]['schema']!r} — the field ids must be reassigned identically"
        )
        assert second[table]["maintenance"] == first[table]["maintenance"], (
            f"the rebuilt {table!r} reports maintenance {second[table]['maintenance']!r}, expected "
            f"{first[table]['maintenance']!r}"
        )
        assert second[table]["arn"] != first[table]["arn"], (
            f"the rebuilt {table!r} reports the deleted table's ARN {first[table]['arn']!r}; the "
            f"second create must mint a new table rather than resurrect the old record"
        )
        assert second[table]["warehouse"] != first[table]["warehouse"], (
            f"the rebuilt {table!r} points at the deleted table's warehouse "
            f"{first[table]['warehouse']!r}"
        )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
