"""s3-website-hosting-delete-on-an-unconfigured-bucket-is-a-quiet-no-op."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-website-hosting-delete-on-an-unconfigured-bucket-is-a-quiet-no-op"
GROUP = "website-config-representation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteBucketWebsite on a bucket with no website succeeds twice, creates nothing, touches nothing else.

    Teardowns rely on deleting a website that may not exist.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-web-")

    neighbour = _new_bucket(ctx, s3, "sim2real-scn-web-")
    cfg = {"IndexDocument": {"Suffix": "index.html"}}
    s3.put_bucket_website(Bucket=neighbour, WebsiteConfiguration=cfg)

    # Two deletes on the never-configured bucket: each must succeed (a raise fails the check here)
    # with an empty body, and neither may touch another bucket's website.
    bodies = [{k: v for k, v in s3.delete_bucket_website(Bucket=bucket).items()
               if k != "ResponseMetadata"} for _ in range(2)]
    assert bodies == [{}, {}], (
        f"DeleteBucketWebsite on a never-configured bucket must succeed with an empty body twice; "
        f"got {bodies!r}"
    )
    code, message = _absent_error(lambda: s3.get_bucket_website(Bucket=bucket))
    assert code == "NoSuchWebsiteConfiguration", (
        f"the no-op deletes must not leave a website document behind; GetBucketWebsite answered "
        f"{code!r}"
    )
    assert message == "The specified bucket does not have a website configuration", (
        f"the NoSuchWebsiteConfiguration refusal must carry its documented message; got {message!r}"
    )
    kept = {k: v for k, v in s3.get_bucket_website(Bucket=neighbour).items() if k != "ResponseMetadata"}
    assert kept == cfg, (
        f"deleting a website that does not exist must not touch the neighbouring bucket's {cfg!r}; "
        f"it now reads {kept!r}"
    )


def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the check's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not empty {bucket}: {exc}") from exc
    try:
        s3.delete_bucket(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - re-raised unless already gone
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


def _absent_error(fn) -> tuple[str, str]:
    """(code, message) of the error fn() raises; a success fails the check — for reading a state
    that may be absent."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
