"""bulk-delete-reports-absent-key-as-deleted."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "bulk-delete-reports-absent-key-as-deleted"
GROUP = "representation"
SERVICES = ["lambda", "s3"]


def _teardown(undo, *not_found: str):
    """Run undo(); a failed delete raises unless its code is one of not_found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_bucket(ctx):
    """A tagged, uniquely-named bucket with its teardown registered."""
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-xsvc-etl-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(ctx, name), "NoSuchBucket"))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    """Delete every version and marker, then the bucket itself."""
    s3 = ctx.client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _list_keys(ctx, bucket, prefix=""):
    """Every key under prefix, across all pages, sorted."""
    keys = []
    pages = ctx.client("s3").get_paginator("list_objects_v2").paginate(
        Bucket=bucket, Prefix=prefix)
    for page in pages:
        keys.extend(o["Key"] for o in page.get("Contents") or [])
    return sorted(keys)


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A bulk DeleteObjects reports an absent key under Deleted, with Errors absent entirely,
    because S3's delete is idempotent; a repeat delete of keys already gone reports the same way.
    """
    s3 = ctx.client("s3")
    bucket = _create_bucket(ctx)

    present = ["converted/one.xlsx", "converted/two.xlsx"]
    for key in present:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")
    absent = "converted/never-existed.xlsx"
    assert _list_keys(ctx, bucket) == sorted(present), (
        f"the bucket lists {_list_keys(ctx, bucket)!r} before the delete, expected "
        f"{sorted(present)!r}"
    )

    # A single-key delete of an absent key is ALSO a success, which is the same rule one call at a
    # time — asserted first so the bulk result below cannot be the only evidence.
    single = s3.delete_object(Bucket=bucket, Key=absent)
    assert single["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"delete_object on an absent key answers 204 No Content, not an error; it answered "
        f"{single['ResponseMetadata']['HTTPStatusCode']!r}"
    )

    result = s3.delete_objects(Bucket=bucket, Delete={"Objects": [
        {"Key": present[0]}, {"Key": absent}, {"Key": present[1]}]})
    reported = sorted(d["Key"] for d in result["Deleted"])
    assert reported == sorted(present + [absent]), (
        f"delete_objects reports {reported!r} under Deleted; all three keys must appear, the absent "
        f"one included — S3's delete is idempotent, so a key that was never there is 'deleted'"
    )
    assert "Errors" not in result, (
        f"Errors must be ABSENT, not an empty list, when every key succeeded; the response carries "
        f"{result.get('Errors')!r}. A caller that branches on the key's presence sees a different "
        f"answer"
    )
    assert all("VersionId" not in d for d in result["Deleted"]), (
        f"an unversioned bucket reports no VersionId on a delete; the response reads "
        f"{result['Deleted']!r}"
    )
    assert _list_keys(ctx, bucket) == [], (
        f"the bucket must be empty after the bulk delete; it lists {_list_keys(ctx, bucket)!r}"
    )

    # And the whole batch is reported even when nothing existed — a repeated bulk delete over keys
    # that are now all gone must answer the same way as the mixed batch above.
    again = s3.delete_objects(Bucket=bucket, Delete={"Objects": [{"Key": k} for k in present]})
    assert sorted(d["Key"] for d in again["Deleted"]) == sorted(present), (
        f"a repeated bulk delete of already-absent keys must report them all as Deleted; it "
        f"reported {again!r}"
    )
    assert "Errors" not in again, (
        f"the repeated delete must report no Errors; it carries {again.get('Errors')!r}"
    )
    assert _list_keys(ctx, bucket) == [], (
        f"the bucket must still list empty via an independent read after the repeat delete; it "
        f"lists {_list_keys(ctx, bucket)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
