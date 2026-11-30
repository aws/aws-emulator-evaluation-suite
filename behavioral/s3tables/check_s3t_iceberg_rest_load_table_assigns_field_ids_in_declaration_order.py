"""s3t-iceberg-rest-load-table-assigns-field-ids-in-declaration-order."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid as _uuid

from behavioral_harness import tags

CHECK = "s3t-iceberg-rest-load-table-assigns-field-ids-in-declaration-order"
GROUP = "s3tables-iceberg-rest"
SERVICES = ["s3tables"]

#: The schema passed to CreateTable, verbatim as an SDK argument. The assertions below are a
#: DERIVATION over these rows, not a frozen copy of the answer: the expected field ids and the
#: required flags are computed from this list at run time.
_FIELDS = (
    {"name": "user_id", "type": "string", "required": True},
    {"name": "event_type", "type": "string", "required": True},
    {"name": "event_timestamp", "type": "long", "required": True},
    {"name": "session_id", "type": "string", "required": False},
)


def _paginate(client, op, key, **kwargs):
    out, token = [], None
    while True:
        extra = {"continuationToken": token} if token else {}
        page = getattr(client, op)(**kwargs, **extra)
        out.extend(page.get(key) or [])
        token = page.get("continuationToken")
        if not token:
            return out


def _drain_and_delete(ctx, arn):
    """Teardown for one table bucket: empty it, then delete it."""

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


def _rest(ctx, method, path, *, body=None, query=""):
    """One SigV4-signed Iceberg REST request against the target's own s3tables endpoint."""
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


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:endpoint", "cap:c2")
def run(ctx) -> None:
    """Loading the table over the Iceberg REST catalog returns a format-version-2 metadata document
    whose schema numbers the declared columns 1..N in declaration order and preserves each
    `required` flag, with an empty default sort order, no snapshot, and the zstd Parquet codec.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"}
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    created = s3t.create_table(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        format="ICEBERG",
        metadata={"iceberg": {"schema": {"fields": [dict(f) for f in _FIELDS]}}},
    )

    prefix = urllib.parse.quote(arn, safe="")
    status, payload = _rest(ctx, "GET", f"/v1/{prefix}/namespaces/{namespace}/tables/{table}")
    assert status == 200, (
        f"loading {namespace}.{table} over the Iceberg REST catalog returned HTTP {status}: "
        f"{payload!r}"
    )
    assert "metadata" in payload and "metadata-location" in payload, (
        f"the load-table response has keys {sorted(payload)!r}; the Iceberg REST specification "
        f"requires `metadata` and `metadata-location`"
    )
    assert payload["metadata-location"] == s3t.get_table(
        tableBucketARN=arn, namespace=namespace, name=table
    )["metadataLocation"], (
        f"the catalog reports metadata-location {payload['metadata-location']!r} while the "
        f"s3tables control plane reports a different metadataLocation for the same table"
    )

    metadata = payload["metadata"]
    assert metadata["format-version"] == 2, (
        f"format-version came back {metadata['format-version']!r}; S3 Tables creates v2 tables"
    )
    assert str(_uuid.UUID(metadata["table-uuid"])) == metadata["table-uuid"], (
        f"table-uuid {metadata['table-uuid']!r} is not the canonical form of a UUID"
    )
    assert metadata["location"] == s3t.get_table(
        tableBucketARN=arn, namespace=namespace, name=table
    )["warehouseLocation"], (
        f"the catalog reports the table's location as {metadata['location']!r} while the s3tables "
        f"control plane reports a different warehouseLocation — the two planes point a reader at "
        f"different storage. (The Iceberg `table-uuid` is deliberately NOT the id inside "
        f"{created['tableARN']!r}: the catalog mints its own, so the warehouse location is the "
        f"identity the two planes share.)"
    )

    schemas = metadata["schemas"]
    assert len(schemas) == 1, (
        f"a freshly created table carries one schema; the catalog returned {len(schemas)}: "
        f"{schemas!r}"
    )
    assert metadata["current-schema-id"] == schemas[0]["schema-id"] == 0, (
        f"current-schema-id is {metadata['current-schema-id']!r} and the only schema's id is "
        f"{schemas[0]['schema-id']!r}; both must be 0 on a new table"
    )
    assert schemas[0]["type"] == "struct", (
        f"the schema's type came back {schemas[0]['type']!r}, expected 'struct'"
    )

    observed = [
        {"id": f["id"], "name": f["name"], "type": f["type"], "required": f["required"]}
        for f in schemas[0]["fields"]
    ]
    expected = [
        {"id": index, "name": field["name"], "type": field["type"],
         "required": field["required"]}
        for index, field in enumerate(_FIELDS, start=1)
    ]
    assert observed == expected, (
        f"the catalog numbered and ordered the columns {observed!r}; the declared order assigns "
        f"ids 1..{len(_FIELDS)} top to bottom, giving {expected!r}"
    )
    assert metadata["last-column-id"] == len(_FIELDS), (
        f"last-column-id is {metadata['last-column-id']!r}; {len(_FIELDS)} columns were declared, "
        f"so the highest assigned id is {len(_FIELDS)}"
    )

    assert metadata["sort-orders"] == [{"order-id": 0, "fields": []}], (
        f"a table created with only a schema carries the single unsorted order; the catalog "
        f"returned {metadata['sort-orders']!r}"
    )
    assert metadata["default-sort-order-id"] == 0, (
        f"default-sort-order-id is {metadata['default-sort-order-id']!r}, expected the unsorted 0"
    )
    assert metadata["current-snapshot-id"] == -1, (
        f"current-snapshot-id is {metadata['current-snapshot-id']!r}; nothing has been written, so "
        f"Iceberg encodes 'no snapshot' as -1 rather than omitting the key"
    )
    assert metadata["snapshots"] == [] and metadata["snapshot-log"] == [], (
        f"snapshots {metadata['snapshots']!r} and snapshot-log {metadata['snapshot-log']!r} must "
        f"both be empty before anything is written"
    )
    assert metadata["properties"] == {"write.parquet.compression-codec": "zstd"}, (
        f"the table properties came back {metadata['properties']!r}; S3 Tables sets exactly the "
        f"zstd Parquet codec, which decides how a writer encodes the data files"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
