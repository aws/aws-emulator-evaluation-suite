"""s3t-iceberg-rest-commit-with-a-mismatched-table-uuid-rejected."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-iceberg-rest-commit-with-a-mismatched-table-uuid-rejected"
GROUP = "s3tables-iceberg-rest"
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


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:endpoint", "cap:c2")
def run(ctx) -> None:
    """An Iceberg REST commit whose `assert-table-uuid` requirement names a different table is
    refused with HTTP 409 and a `CommitFailedException` body, the table's metadata location does
    not move, and the identical commit with the real UUID is then accepted.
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
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG", metadata=_SCHEMA
    )

    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{table}"
    status, loaded = _rest(ctx, "GET", path)
    assert status == 200, f"loading the table returned HTTP {status}: {loaded!r}"
    real_uuid = loaded["metadata"]["table-uuid"]
    before = s3t.get_table(
        tableBucketARN=arn, namespace=namespace, name=table
    )["metadataLocation"]

    # A second table in the same namespace supplies a UUID that is real but belongs elsewhere, so
    # the refusal cannot be explained by the value merely being malformed.
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name="user_events_other", format="ICEBERG",
        metadata=_SCHEMA,
    )
    status, other = _rest(
        ctx, "GET", f"/v1/{prefix}/namespaces/{namespace}/tables/user_events_other"
    )
    assert status == 200, f"loading the sibling table returned HTTP {status}: {other!r}"
    wrong_uuid = other["metadata"]["table-uuid"]
    assert wrong_uuid != real_uuid, (
        f"both tables report table-uuid {real_uuid!r}; the catalog must mint one per table or the "
        f"requirement below cannot fail"
    )

    def _commit(uuid_value):
        return _rest(
            ctx,
            "POST",
            path,
            body={
                "identifier": {"namespace": [namespace], "name": table},
                "requirements": [{"type": "assert-table-uuid", "uuid": uuid_value}],
                "updates": [
                    {
                        "action": "add-sort-order",
                        "sort-order": {
                            "order-id": 1,
                            "fields": [
                                {
                                    "source-id": 1,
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

    status, refused = _commit(wrong_uuid)
    assert status == 409, (
        f"committing against a sibling table's UUID returned HTTP {status} with {refused!r}; the "
        f"Iceberg REST specification maps a failed requirement to 409"
    )
    assert refused["error"]["type"] == "CommitFailedException", (
        f"the refusal body reports type {refused['error']['type']!r}, expected "
        f"CommitFailedException; the whole body was {refused!r}"
    )
    assert refused["error"]["code"] == 409, (
        f"the refusal body reports code {refused['error']['code']!r}; the Iceberg error document "
        f"repeats the HTTP status inside itself"
    )

    status, unchanged = _rest(ctx, "GET", path)
    assert status == 200, f"re-loading the table returned HTTP {status}: {unchanged!r}"
    assert unchanged["metadata"]["sort-orders"] == [{"order-id": 0, "fields": []}], (
        f"after the refused commit the table's sort orders read "
        f"{unchanged['metadata']['sort-orders']!r}; a failed requirement must apply no update"
    )
    after_refusal = s3t.get_table(
        tableBucketARN=arn, namespace=namespace, name=table
    )["metadataLocation"]
    assert after_refusal == before, (
        f"the metadata location moved from {before!r} to {after_refusal!r} despite the refusal"
    )

    status, accepted = _commit(real_uuid)
    assert status == 200, (
        f"the identical commit with the table's real UUID returned HTTP {status}: {accepted!r}"
    )

    status, reloaded = _rest(ctx, "GET", path)
    assert status == 200, f"re-loading the accepted table returned HTTP {status}: {reloaded!r}"
    assert reloaded["metadata"]["default-sort-order-id"] == 1, (
        f"an independent reload reports default-sort-order-id "
        f"{reloaded['metadata']['default-sort-order-id']!r}, expected the order the accepted "
        f"commit just added"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
