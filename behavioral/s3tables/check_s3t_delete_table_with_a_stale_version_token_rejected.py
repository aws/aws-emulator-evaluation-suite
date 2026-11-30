"""s3t-delete-table-with-a-stale-version-token-rejected."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from behavioral_harness import tags

CHECK = "s3t-delete-table-with-a-stale-version-token-rejected"
GROUP = "s3tables-concurrency"
SERVICES = ["s3tables"]

#: A minimal Iceberg schema, reproduced as an SDK argument.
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
    """Every page of a list op; a listing is complete only once there is no continuation token."""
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

def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )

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


@tags("axis:rejection", "concern:negative-classes", "plane:control", "plane:data", "dp:endpoint", "cap:c2")
def run(ctx) -> None:
    """A table's `versionToken` tracks only its Iceberg metadata: a maintenance put, a rename and
    a tag leave it unchanged, but an Iceberg REST sort-order commit rotates it. DeleteTable with
    the pre-commit token is refused with `ConflictException`; with the post-commit token it succeeds.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_without_compaction"
    created = s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG", metadata=_SCHEMA
    )
    stale = created["versionToken"]

    def _token(name):
        return s3t.get_table(
            tableBucketARN=arn, namespace=namespace, name=name
        )["versionToken"]

    assert _token(table) == stale, (
        f"GetTable reports versionToken {_token(table)!r} while CreateTable returned {stale!r}; "
        f"the two reads of one token must agree before anything mutates the table"
    )

    s3t.put_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table,
        type="icebergCompaction", value={"status": "disabled"},
    )
    assert _token(table) == stale, (
        f"a maintenance put rotated the token to {_token(table)!r}; the token covers the table's "
        f"Iceberg metadata, which a maintenance setting is not part of"
    )

    renamed = "user_events_without_compaction_renamed"
    s3t.rename_table(
        tableBucketARN=arn, namespace=namespace, name=table, newName=renamed
    )
    assert _token(renamed) == stale, (
        f"a rename rotated the token to {_token(renamed)!r}; the name is control-plane state and "
        f"lives outside the Iceberg metadata the token covers"
    )

    s3t.tag_resource(resourceArn=created["tableARN"], tags={"sim2real": "token-probe"})
    assert _token(renamed) == stale, (
        f"tagging rotated the token to {_token(renamed)!r}; tags are control-plane state"
    )

    prefix = urllib.parse.quote(arn, safe="")
    path = f"/v1/{prefix}/namespaces/{namespace}/tables/{renamed}"
    status, loaded = _rest(ctx, "GET", path)
    assert status == 200, f"loading the renamed table returned HTTP {status}: {loaded!r}"
    status, committed = _rest(
        ctx,
        "POST",
        path,
        body={
            "identifier": {"namespace": [namespace], "name": renamed},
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
    assert status == 200, f"committing a sort order returned HTTP {status}: {committed!r}"

    current = _token(renamed)
    assert current != stale, (
        f"the Iceberg metadata commit left the token at {stale!r}; a committed metadata change "
        f"must rotate it, or a stale writer can overwrite the commit"
    )

    code, message = _error(
        s3t.delete_table,
        tableBucketARN=arn,
        namespace=namespace,
        name=renamed,
        versionToken=stale,
    )
    assert code == "ConflictException", (
        f"deleting with the pre-commit token {stale!r} was rejected with {code!r}; real S3 Tables "
        f"answers ConflictException because the provided token does not match the table's"
    )
    assert message == "Provided version token does not match the table version token.", (
        f"ConflictException carried message {message!r}, expected the exact version-token-mismatch "
        f"text real S3 Tables returns"
    )
    survivors = [t["name"] for t in _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        1,
        "ListTables after the refused delete",
    )]
    assert survivors == [renamed], (
        f"after the refused delete the bucket holds {survivors!r}, expected the table to survive "
        f"as {renamed!r}"
    )

    s3t.delete_table(
        tableBucketARN=arn, namespace=namespace, name=renamed, versionToken=current
    )
    assert _settle(
        lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
        0,
        "ListTables after the accepted delete",
    ) == [], (
        "the delete with the current token was accepted but the table is still listed"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
