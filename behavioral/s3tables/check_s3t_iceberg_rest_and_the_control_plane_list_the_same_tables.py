"""s3t-iceberg-rest-and-the-control-plane-list-the-same-tables."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-iceberg-rest-and-the-control-plane-list-the-same-tables"
GROUP = "s3tables-iceberg-rest"
SERVICES = ["s3tables"]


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


@tags("axis:happy-path", "concern:data-plane", "concern:e2e", "plane:data", "dp:endpoint",
      "cap:c2")
def run(ctx) -> None:
    """The Iceberg REST catalog and the s3tables control plane must enumerate the same estate even
    with a table name deliberately repeated across two namespaces: an emulator that keys tables by
    name alone collapses the two repeated-name rows into one on whichever plane answers second.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket,
        tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"},
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    first = ctx.unique_name("sim2real_ns_a_")
    second = ctx.unique_name("sim2real_ns_b_")
    for namespace in (first, second):
        s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    planned = [
        (first, "user_events_with_sort_compaction"),
        (first, "user_events_without_compaction"),
        (second, "user_events_without_compaction"),
    ]
    for namespace, table in planned:
        s3t.create_table(
            tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG"
        )

    sdk_tables = _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        len(planned),
        "ListTables over the two namespaces",
    )
    assert len(sdk_tables) == len(planned), (
        f"ListTables returned {len(sdk_tables)} tables, expected the {len(planned)} that were "
        f"created: {[(t['namespace'], t['name']) for t in sdk_tables]!r}"
    )
    sdk_pairs = sorted((t["namespace"][0], t["name"]) for t in sdk_tables)
    assert sdk_pairs == sorted(planned), (
        f"ListTables enumerated {sdk_pairs!r}, expected {sorted(planned)!r}"
    )

    prefix = urllib.parse.quote(arn, safe="")
    status, listed_namespaces = _rest(ctx, "GET", f"/v1/{prefix}/namespaces")
    assert status == 200, (
        f"GET /iceberg/v1/<prefix>/namespaces returned HTTP {status}: {listed_namespaces!r}"
    )
    assert sorted(listed_namespaces["namespaces"]) == sorted([[first], [second]]), (
        f"the catalog listed namespaces {listed_namespaces['namespaces']!r}; the Iceberg REST "
        f"encoding is a list of multipart-name lists, so two namespaces give "
        f"{sorted([[first], [second]])!r}"
    )

    catalog_pairs = []
    for namespace in (first, second):
        status, listed = _rest(ctx, "GET", f"/v1/{prefix}/namespaces/{namespace}/tables")
        assert status == 200, (
            f"GET tables for namespace {namespace!r} returned HTTP {status}: {listed!r}"
        )
        for identifier in listed["identifiers"]:
            assert identifier["namespace"] == [namespace], (
                f"the catalog returned identifier {identifier!r} while listing namespace "
                f"{namespace!r}; the identifier must carry its own namespace as a list"
            )
            catalog_pairs.append((identifier["namespace"][0], identifier["name"]))

    assert sorted(catalog_pairs) == sdk_pairs, (
        f"the Iceberg catalog enumerated {sorted(catalog_pairs)!r} while the s3tables control "
        f"plane enumerated {sdk_pairs!r}; the two planes describe different estates"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
