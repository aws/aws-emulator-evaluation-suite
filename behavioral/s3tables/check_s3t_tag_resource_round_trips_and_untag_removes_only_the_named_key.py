"""s3t-tag-resource-round-trips-and-untag-removes-only-the-named-key."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3t-tag-resource-round-trips-and-untag-removes-only-the-named-key"
GROUP = "s3tables-estate-config"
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
    """S3 Tables refuses to delete a non-empty bucket, so teardown walks its children first."""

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


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c1")
def run(ctx) -> None:
    """A batched TagResource call merges a new key and an overwritten key into the existing map in
    one request, and a batched UntagResource naming a present key alongside one never applied
    removes only the present key, no-ops on the absent one, and leaves every other key untouched.
    """
    s3t = ctx.client("s3tables")
    bucket = ctx.unique_name("sim2real-s3t-")
    arn = s3t.create_table_bucket(name=bucket)["arn"]
    ctx.on_cleanup(_drain_and_delete(ctx, arn))

    s3t.tag_resource(resourceArn=arn, tags={"alpha": "1", "beta": "2", "gamma": "3"})
    baseline = s3t.list_tags_for_resource(resourceArn=arn)["tags"]
    assert baseline == {"alpha": "1", "beta": "2", "gamma": "3"}, (
        f"after tagging three keys in one call the bucket reports {baseline!r}, expected all three"
    )

    s3t.tag_resource(resourceArn=arn, tags={"beta": "2-updated", "delta": "4"})
    merged = s3t.list_tags_for_resource(resourceArn=arn)["tags"]
    assert merged == {"alpha": "1", "beta": "2-updated", "gamma": "3", "delta": "4"}, (
        f"a second TagResource naming one overwritten key and one new key in the same call left "
        f"the bucket reporting {merged!r}; it must merge both over the existing map, not replace it"
    )

    s3t.untag_resource(resourceArn=arn, tagKeys=["beta", "never-applied", "gamma"])
    remaining = s3t.list_tags_for_resource(resourceArn=arn)["tags"]
    assert remaining == {"alpha": "1", "delta": "4"}, (
        f"a single UntagResource call naming 'beta' and 'gamma' (present) alongside "
        f"'never-applied' (absent) left the bucket reporting {remaining!r}; it must remove exactly "
        f"the present keys it named, treat the absent one as a no-op without raising, and leave "
        f"every other key untouched"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
