"""s3t-a-sort-order-commit-advances-the-metadata-location-and-version-token."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-a-sort-order-commit-advances-the-metadata-location-and-version-token"
GROUP = "s3tables-iceberg-rest"
SERVICES = ["s3tables"]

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


@tags("axis:happy-path", "concern:e2e", "concern:data-plane", "plane:data", "plane:control",
      "dp:endpoint", "cap:c2")
def run(ctx) -> None:
    """A sort order committed through the Iceberg REST catalog propagates into the s3tables
    control plane: `metadataLocation` advances to the next numbered file with the old one kept in
    `metadata-log`, `versionToken` and `modifiedAt` move, and GetTableMetadataLocation agrees."""
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    s3t.create_table(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        format="ICEBERG",
        metadata={"iceberg": {"schema": {"fields": [dict(f) for f in _FIELDS]}}},
    )

    before = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=table)
    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{table}"
    status, loaded = _rest(ctx, "GET", path)
    assert status == 200, f"loading the table before the commit returned HTTP {status}: {loaded!r}"

    # `user_id` is the column the task sorts on; its id is read from the loaded schema rather than
    # assumed, so the commit addresses the column by the identity the catalog actually assigned.
    fields = loaded["metadata"]["schemas"][0]["fields"]
    source_ids = [f["id"] for f in fields if f["name"] == "user_id"]
    assert len(source_ids) == 1, (
        f"expected exactly one column named 'user_id' in the loaded schema, found "
        f"{[f['name'] for f in fields]!r}"
    )

    status, committed = _rest(
        ctx,
        "POST",
        path,
        body={
            "identifier": {"namespace": [namespace], "name": table},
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
    assert status == 200, (
        f"committing the sort order returned HTTP {status}: {committed!r}"
    )
    assert committed["metadata"]["default-sort-order-id"] == 1, (
        f"the commit response reports default-sort-order-id "
        f"{committed['metadata']['default-sort-order-id']!r}; `set-default-sort-order` with the "
        f"sentinel -1 means 'the order just added', which is 1"
    )
    assert committed["metadata"]["sort-orders"] == [
        {"order-id": 0, "fields": []},
        {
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
    ], (
        f"after the commit the table's sort orders read "
        f"{committed['metadata']['sort-orders']!r}; the original unsorted order is retained and "
        f"the new one appended"
    )
    assert committed["metadata"]["metadata-log"] == [
        {
            "metadata-file": before["metadataLocation"],
            "timestamp-ms": committed["metadata"]["metadata-log"][0]["timestamp-ms"],
        }
    ], (
        f"metadata-log reads {committed['metadata']['metadata-log']!r}; it must retain exactly the "
        f"pre-commit metadata file {before['metadataLocation']!r}"
    )

    after = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=table)
    assert after["metadataLocation"] == committed["metadata-location"], (
        f"the control plane reports metadataLocation {after['metadataLocation']!r} while the "
        f"catalog's commit returned {committed['metadata-location']!r}; the commit did not "
        f"propagate"
    )
    assert after["metadataLocation"] != before["metadataLocation"], (
        f"metadataLocation is still {before['metadataLocation']!r} after the commit; a committed "
        f"metadata change writes a new numbered metadata file"
    )
    assert "/metadata/00001-" in after["metadataLocation"], (
        f"the post-commit metadataLocation {after['metadataLocation']!r} does not carry the 00001 "
        f"sequence number; the pre-commit file was {before['metadataLocation']!r}"
    )
    assert after["versionToken"] != before["versionToken"], (
        f"versionToken is still {before['versionToken']!r}; the optimistic-concurrency token must "
        f"change when the table's metadata does, or a stale writer can overwrite the commit"
    )
    assert after["modifiedAt"] > after["createdAt"], (
        f"modifiedAt {after['modifiedAt']!r} is not after createdAt {after['createdAt']!r}, so the "
        f"commit left no trace on the control-plane record"
    )

    pointer = s3t.get_table_metadata_location(
        tableBucketARN=arn, namespace=namespace, name=table
    )
    assert pointer["metadataLocation"] == after["metadataLocation"], (
        f"GetTableMetadataLocation reports {pointer['metadataLocation']!r} while GetTable reports "
        f"{after['metadataLocation']!r}; the two reads of one pointer disagree"
    )
    assert pointer["versionToken"] == after["versionToken"], (
        f"GetTableMetadataLocation reports versionToken {pointer['versionToken']!r} while GetTable "
        f"reports {after['versionToken']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
