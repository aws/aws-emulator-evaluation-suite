"""s3t-iceberg-rest-config-returns-the-warehouse-arn-as-the-prefix."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-iceberg-rest-config-returns-the-warehouse-arn-as-the-prefix"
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


def _rest(ctx, method, path, *, body=None, query=""):
    """One SigV4-signed Iceberg REST request against the target's own s3tables endpoint.

    The catalog is a plain HTTP API nested under the service endpoint rather than an AWS-API
    operation, so there is no SDK client for it: the request is built, signed with the target's
    credentials and sent with urllib. The base URL is read off the boto3 client, never written as a
    literal, so the same code addresses an emulator.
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


@tags("axis:happy-path", "concern:data-plane", "plane:data", "dp:endpoint", "cap:c1")
def run(ctx) -> None:
    """The Iceberg REST catalog's `/v1/config` endpoint answers a table bucket ARN with that same
    ARN, percent-encoded, as the `prefix` every later catalog path must carry — plus the S3FileIO
    implementation and the object-storage write defaults an Iceberg client configures itself from.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags={"sim2real:managed": "true"})["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    status, payload = _rest(
        ctx, "GET", "/v1/config", query="warehouse=" + urllib.parse.quote(arn, safe="")
    )
    assert status == 200, (
        f"GET /iceberg/v1/config for warehouse {arn!r} returned HTTP {status}: {payload!r}"
    )
    assert set(payload) == {"defaults", "overrides"}, (
        f"the config response has keys {sorted(payload)!r}; the Iceberg REST specification requires "
        f"exactly `defaults` and `overrides`"
    )
    assert payload["overrides"] == {}, (
        f"S3 Tables sends no overrides; this catalog returned {payload['overrides']!r}, which would "
        f"take precedence over everything a client configures"
    )

    defaults = payload["defaults"]
    assert defaults["prefix"] == urllib.parse.quote(arn, safe=""), (
        f"the catalog's prefix is {defaults['prefix']!r}; it must be the warehouse ARN {arn!r} "
        f"percent-encoded, since that is what every later catalog path is built from"
    )
    assert urllib.parse.unquote(defaults["prefix"]) == arn, (
        f"unquoting the prefix gives {urllib.parse.unquote(defaults['prefix'])!r}, not the "
        f"warehouse ARN {arn!r}"
    )
    assert defaults["io-impl"] == "org.apache.iceberg.aws.s3.S3FileIO", (
        f"io-impl came back {defaults['io-impl']!r}; a client that configures a different FileIO "
        f"cannot read the table's data files"
    )
    assert defaults["write.object-storage.enabled"] == "true", (
        f"write.object-storage.enabled came back "
        f"{defaults['write.object-storage.enabled']!r}, expected the string 'true' — these are "
        f"Iceberg properties, so every value is a string"
    )
    assert defaults["write.object-storage.partitioned-paths"] == "false", (
        f"write.object-storage.partitioned-paths came back "
        f"{defaults['write.object-storage.partitioned-paths']!r}, expected the string 'false'"
    )
    assert defaults["s3.delete-enabled"] == "false", (
        f"s3.delete-enabled came back {defaults['s3.delete-enabled']!r}; S3 Tables owns file "
        f"deletion through its maintenance jobs and must tell the client not to delete"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
