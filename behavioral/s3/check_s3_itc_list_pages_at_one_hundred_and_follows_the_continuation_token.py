"""s3-itc-list-pages-at-one-hundred-and-follows-the-continuation-token."""

from __future__ import annotations


from behavioral_harness import tags


CHECK = "s3-itc-list-pages-at-one-hundred-and-follows-the-continuation-token"
GROUP = "itc-derivation"
SERVICES = ["s3"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """List returns 100 configurations per page, then the rest behind NextContinuationToken.

    Of 105 configurations the first page holds 100 and a token, the second the last five; the pages are
    disjoint and Id-sorted, so a caller following the token by hand sees every configuration once.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-itc-pg-")
    ids = [f"cfg-{i:03d}" for i in range(105)]
    for cid in ids:
        _put(s3, bucket, {"Id": cid, "Status": "Enabled",
                          "Tierings": [{"Days": 90, "AccessTier": "ARCHIVE_ACCESS"}]})

    first = _list_page(s3, bucket)
    page1 = [e["Id"] for e in first.get("IntelligentTieringConfigurationList") or []]
    assert len(page1) == 100, f"the first page must hold exactly 100 configurations; it holds {len(page1)}"
    assert first.get("IsTruncated") is True, f"105 configurations cannot fit one page; IsTruncated={first.get('IsTruncated')!r}"
    token = first.get("NextContinuationToken")
    assert token, f"a truncated page must carry NextContinuationToken; keys are {sorted(first)!r}"

    second = _list_page(s3, bucket, ContinuationToken=token)
    page2 = [e["Id"] for e in second.get("IntelligentTieringConfigurationList") or []]
    assert page2 == ids[100:], f"the second page must hold the last five Ids {ids[100:]!r}; got {page2!r}"
    assert second.get("IsTruncated") is False, f"the last page must not be truncated; got {second.get('IsTruncated')!r}"
    assert second.get("ContinuationToken") == token, "the second page must echo the token it was asked with"
    assert "NextContinuationToken" not in second, f"the last page carries no next token; got {second.get('NextContinuationToken')!r}"
    assert page1 + page2 == ids, "the two pages together must be every Id once, in Id order"


# ===== helpers (self-contained) =====
def _new_bucket(ctx, s3, prefix: str) -> str:
    """Create a bucket in the client's region and register its teardown immediately."""
    bucket = ctx.unique_name(prefix)
    kwargs = {"Bucket": bucket}
    # us-east-1 is the one region where CreateBucketConfiguration must be omitted.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, bucket))
    return bucket


def _empty_and_delete_bucket(ctx, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raise unless already gone.

    Intelligent-Tiering configurations are bucket sub-resources and go with the bucket, so they
    need no teardown of their own.
    """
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


def _put(s3, bucket: str, config: dict) -> None:
    """PutBucketIntelligentTieringConfiguration with the query Id taken from the document."""
    s3.put_bucket_intelligent_tiering_configuration(
        Bucket=bucket, Id=config["Id"], IntelligentTieringConfiguration=config)


def _list_page(s3, bucket: str, **kwargs) -> dict:
    """One ListBucketIntelligentTieringConfigurations page minus ResponseMetadata: which KEYS are
    present is part of the claim (an unconfigured bucket omits the list key entirely)."""
    resp = s3.list_bucket_intelligent_tiering_configurations(Bucket=bucket, **kwargs)
    return {k: v for k, v in resp.items() if k != "ResponseMetadata"}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
