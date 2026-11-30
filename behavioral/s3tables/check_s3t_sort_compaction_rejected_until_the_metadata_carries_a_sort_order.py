"""s3t-sort-compaction-rejected-until-the-metadata-carries-a-sort-order."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-sort-compaction-rejected-until-the-metadata-carries-a-sort-order"
GROUP = "s3tables-maintenance-config"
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


def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The AWS (Error.Code, Error.Message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "concern:data-plane", "plane:data",
      "plane:control", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """Enabling SORT compaction on a table whose Iceberg metadata carries no sort order is
    rejected with `BadRequestException`, leaving the configuration at its `auto` default; the
    identical call succeeds once a sort order is committed through the Iceberg REST catalog."""
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real-check": CHECK})["arn"]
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

    sort_value = {"status": "enabled", "settings": {"icebergCompaction": {"strategy": "sort"}}}

    # The rejection.
    refusal = _error(
        s3t.put_table_maintenance_configuration,
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        type="icebergCompaction",
        value=sort_value,
    )
    assert refusal == (
        "BadRequestException",
        "The specified compaction strategy requires sort order in the table metadata. Please "
        "refer to the S3 Tables documentation for steps on configuring sort order.",
    ), (
        f"enabling sort compaction on a table with no sort order was rejected with {refusal!r}; "
        f"real S3 Tables answers BadRequestException with the exact message naming the missing "
        f"sort order"
    )

    # The effect is absent: the configuration still reads its untouched default.
    refused = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]["icebergCompaction"]
    assert refused["settings"]["icebergCompaction"]["strategy"] == "auto", (
        f"after the refusal the compaction strategy reads "
        f"{refused['settings']['icebergCompaction']['strategy']!r}; a rejected put must leave the "
        f"default `auto` in place"
    )

    # The positive control: the operation works, so only the precondition was refused.
    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        type="icebergCompaction",
        value={
            "status": "enabled",
            "settings": {"icebergCompaction": {"strategy": "binpack", "targetFileSizeMB": 256}},
        },
    )
    control = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]["icebergCompaction"]
    assert control["settings"]["icebergCompaction"] == {
        "strategy": "binpack", "targetFileSizeMB": 256
    }, (
        f"the control put of a binpack strategy read back "
        f"{control['settings']['icebergCompaction']!r}, expected the binpack and 256 MiB that were "
        f"sent"
    )

    # The repair: give the table a sort order over the Iceberg REST catalog.
    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{table}"
    status, loaded = _rest(ctx, "GET", path)
    assert status == 200, f"loading the table over the catalog returned HTTP {status}: {loaded!r}"
    source_ids = [f["id"] for f in loaded["metadata"]["schemas"][0]["fields"]
                  if f["name"] == "user_id"]
    assert len(source_ids) == 1, (
        f"expected exactly one column named 'user_id', the loaded schema has "
        f"{[f['name'] for f in loaded['metadata']['schemas'][0]['fields']]!r}"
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
    assert status == 200, f"committing the sort order returned HTTP {status}: {committed!r}"
    assert committed["metadata"]["default-sort-order-id"] == 1, (
        f"the commit left default-sort-order-id at "
        f"{committed['metadata']['default-sort-order-id']!r}; the repair did not take effect, so "
        f"the retry below would prove nothing"
    )

    # The identical put now succeeds.
    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
        type="icebergCompaction",
        value=sort_value,
    )
    repaired = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]["icebergCompaction"]
    assert repaired["status"] == "enabled", (
        f"after the repair the compaction status reads {repaired['status']!r}, expected 'enabled'"
    )
    assert repaired["settings"]["icebergCompaction"]["strategy"] == "sort", (
        f"after the repair the strategy reads "
        f"{repaired['settings']['icebergCompaction']['strategy']!r}; the identical put that was "
        f"refused before the sort order existed must now land as `sort`"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
