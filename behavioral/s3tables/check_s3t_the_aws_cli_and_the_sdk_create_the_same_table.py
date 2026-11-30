"""s3t-the-aws-cli-and-the-sdk-create-the-same-table."""

from __future__ import annotations

import json
import subprocess
import time

from behavioral_harness import tags

CHECK = "s3t-the-aws-cli-and-the-sdk-create-the-same-table"
GROUP = "s3tables-estate-config"
SERVICES = ["s3tables"]

#: The Iceberg schema both creation paths pass as the table's metadata argument.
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
    """Every page of a list op; a single page may not hold every row."""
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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A table created via `aws s3tables create-table` and one created via the equivalent boto3
    call have GetTable projections identical in every field but the per-table identity, and both
    land the same Iceberg schema — visible together through ListTables at the bucket.
    """
    from fidelity_tests_runner import require_tools

    require_tools("aws")

    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(
        name=bucket, tags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-s3t"},
    )["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])

    via_sdk = "user_events_via_sdk"
    s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=via_sdk, format="ICEBERG",
        metadata=_SCHEMA,
    )

    via_cli = "user_events_via_cli"
    completed = subprocess.run(
        [
            "aws", "s3tables", "create-table",
            "--table-bucket-arn", arn,
            "--namespace", namespace,
            "--name", via_cli,
            "--format", "ICEBERG",
            "--metadata", json.dumps(_SCHEMA),
            "--region", ctx.region,
            "--output", "json",
        ],
        env=ctx.subprocess_env(), capture_output=True, text=True, timeout=120,
    )
    assert completed.returncode == 0, (
        f"`aws s3tables create-table` exited {completed.returncode}: "
        f"{completed.stderr[-500:]!r}"
    )
    cli_payload = json.loads(completed.stdout)
    assert set(cli_payload) == {"tableARN", "versionToken"}, (
        f"the CLI printed keys {sorted(cli_payload)!r}; CreateTable returns exactly the table ARN "
        f"and its version token"
    )

    identity = {"name", "tableARN", "versionToken", "metadataLocation", "warehouseLocation",
                "createdAt", "modifiedAt"}
    sdk_view = {k: v for k, v in
                s3t.get_table(tableBucketARN=arn, namespace=namespace, name=via_sdk).items()
                if k != "ResponseMetadata"}
    cli_view = {k: v for k, v in s3t.get_table(tableArn=cli_payload["tableARN"]).items()
                if k != "ResponseMetadata"}

    assert cli_view["name"] == via_cli, (
        f"the ARN the CLI printed resolves to a table named {cli_view['name']!r}, expected "
        f"{via_cli!r}"
    )
    assert set(cli_view) == set(sdk_view), (
        f"the CLI-created table projects keys {sorted(cli_view)!r} and the SDK-created one "
        f"{sorted(sdk_view)!r}; the front end must not change the resource's shape"
    )
    shared_cli = {k: v for k, v in cli_view.items() if k not in identity}
    shared_sdk = {k: v for k, v in sdk_view.items() if k not in identity}
    assert shared_cli == shared_sdk, (
        f"outside the per-table identity fields the two tables differ: the CLI gave "
        f"{shared_cli!r} and the SDK gave {shared_sdk!r}"
    )
    assert cli_view["metadataLocation"].endswith(".metadata.json"), (
        f"the CLI-created table reports metadataLocation {cli_view['metadataLocation']!r}; the "
        f"`--metadata` schema must have produced an Iceberg metadata file"
    )

    both = sorted(
        t["name"] for t in _settle(
            lambda: _paginate(s3t, "list_tables", "tables", tableBucketARN=arn),
            2,
            "ListTables after the CLI and the SDK each created one table",
        )
    )
    assert both == sorted([via_cli, via_sdk]), (
        f"the bucket lists {both!r}, expected exactly the CLI-created and SDK-created tables"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
