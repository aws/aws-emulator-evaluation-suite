"""s3t-an-explicit-deny-in-the-bucket-policy-blocks-the-maintenance-read."""

from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "s3t-an-explicit-deny-in-the-bucket-policy-blocks-the-maintenance-read"
GROUP = "s3tables-authorization"
SERVICES = ["s3tables"]

_SIM2REAL_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}

def _paginate(client, op, key, **kwargs):
    """Every page of a list op, since a single page can undercount a listing still filling in."""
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


def _error(fn, *args, **kwargs) -> tuple[str, str]:
    """The AWS (code, message) a call raises. Raises if the call unexpectedly SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn(*args, **kwargs)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(
        f"the call was expected to be rejected but succeeded, returning {result!r}"
    )


@tags("axis:rejection", "concern:negative-classes", "plane:control", "cap:c7")
def run(ctx) -> None:
    """A bucket policy that explicitly denies `s3tables:GetTableMaintenanceConfiguration` blocks
    exactly that read with `AccessDeniedException`, leaves GetTable on the same table working, and
    stops applying the moment the policy is deleted."""
    s3t = ctx.client("s3tables")
    caller_arn = ctx.client("sts").get_caller_identity()["Arn"]
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket, tags=_SIM2REAL_TAGS)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    namespace = ctx.unique_name("sim2real_ns_")
    s3t.create_namespace(tableBucketARN=arn, namespace=[namespace])
    table = "user_events_with_sort_compaction"
    table_arn = s3t.create_table(
        tableBucketARN=arn, namespace=namespace, name=table, format="ICEBERG", tags=_SIM2REAL_TAGS
    )["tableARN"]

    before = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]
    assert "icebergCompaction" in before, (
        f"the maintenance read must succeed before the policy is attached, or the denial below "
        f"grades nothing; it returned {sorted(before)!r}"
    )

    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyMaintenanceRead",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3tables:GetTableMaintenanceConfiguration"],
                "Resource": f"{arn}/table/*",
            }
        ],
    }
    s3t.put_table_bucket_policy(tableBucketARN=arn, resourcePolicy=json.dumps(policy))
    ctx.on_cleanup(lambda: s3t.delete_table_bucket_policy(tableBucketARN=arn))

    stored = json.loads(s3t.get_table_bucket_policy(tableBucketARN=arn)["resourcePolicy"])
    assert stored["Statement"][0]["Effect"] == "Deny", (
        f"the stored policy's first statement reads {stored['Statement'][0]!r}, expected the Deny "
        f"that was sent"
    )

    code, message = _error(
        s3t.get_table_maintenance_configuration,
        tableBucketARN=arn,
        namespace=namespace,
        name=table,
    )
    assert code == "AccessDeniedException", (
        f"the denied read was refused with {code!r}; real S3 Tables answers AccessDeniedException "
        f"for an explicit deny in a resource-based policy"
    )
    expected_message = (
        f"User: {caller_arn} is not authorized to perform: "
        f"s3tables:GetTableMaintenanceConfiguration on resource: {table_arn} with an explicit "
        f"deny in a resource-based policy"
    )
    assert message == expected_message, f"expected {expected_message!r}, got {message!r}"

    control = s3t.get_table(tableBucketARN=arn, namespace=namespace, name=table)
    assert control["name"] == table, (
        f"GetTable on the same table returned {control.get('name')!r}; the policy denies only "
        f"GetTableMaintenanceConfiguration, so every other action must stay allowed"
    )

    s3t.delete_table_bucket_policy(tableBucketARN=arn)
    repaired = s3t.get_table_maintenance_configuration(
        tableBucketARN=arn, namespace=namespace, name=table
    )["configuration"]
    assert repaired == before, (
        f"after deleting the policy the maintenance read returned {repaired!r}, expected the "
        f"pre-policy configuration {before!r} — the denial must be lifted and nothing else changed"
    )
if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
