"""s3-metrics-cfg-tag-filter-matches-object-tags-written-at-put-and-afterwards."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-metrics-cfg-tag-filter-matches-object-tags-written-at-put-and-afterwards"
GROUP = "metrics-config-source-selection"
SERVICES = ["s3"]

_TAG = {"Key": "priority", "Value": "high"}
_SECOND = {"Key": "team", "Value": "core"}


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Tags written via the x-amz-tagging header and via PutObjectTagging yield the same tag set.

    The metrics tag filter round-trips and matches those tags; an untagged object reports TagSet [].
    """
    # Request metrics take up to 15 minutes to reach CloudWatch, so only object state is checked.
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3, "sim2real-scn-met-")

    s3.put_bucket_metrics_configuration(
        Bucket=bucket, Id="ImportantTag",
        MetricsConfiguration={"Id": "ImportantTag", "Filter": {"Tag": _TAG}})
    declared = s3.get_bucket_metrics_configuration(
        Bucket=bucket, Id="ImportantTag")["MetricsConfiguration"]["Filter"]["Tag"]
    assert declared == _TAG, (
        f"the configuration's tag filter must round-trip verbatim before it can be used as the "
        f"predicate under test; got {declared!r}"
    )

    # Route 1: tagged in the PutObject request itself, via the x-amz-tagging header.
    s3.put_object(Bucket=bucket, Key="important/at-put.txt", Body=b"at-put",
                  Tagging=f"{_TAG['Key']}={_TAG['Value']}&{_SECOND['Key']}={_SECOND['Value']}")
    # Route 2: written, then tagged by a separate call.
    s3.put_object(Bucket=bucket, Key="important/after-put.txt", Body=b"after-put")
    s3.put_object_tagging(Bucket=bucket, Key="important/after-put.txt",
                          Tagging={"TagSet": [dict(_TAG), dict(_SECOND)]})
    # The barrier: an object the filter must not select.
    s3.put_object(Bucket=bucket, Key="important/untagged.txt", Body=b"untagged")

    keys = _keys(s3, bucket)
    assert keys == ["important/after-put.txt", "important/at-put.txt", "important/untagged.txt"], (
        f"all three objects must be readable before their tags can be compared; the bucket lists "
        f"{keys!r}"
    )

    at_put = _tagset(s3, bucket, "important/at-put.txt")
    after_put = _tagset(s3, bucket, "important/after-put.txt")
    want = {(_TAG["Key"], _TAG["Value"]), (_SECOND["Key"], _SECOND["Value"])}
    assert at_put == want, (
        f"the object tagged in its PutObject request must carry exactly {sorted(want)!r}; "
        f"GetObjectTagging returned {sorted(at_put)!r}"
    )
    assert after_put == at_put, (
        f"tagging at PUT and tagging afterwards must reach the same object state; the two routes "
        f"produced {sorted(at_put)!r} and {sorted(after_put)!r}"
    )
    assert (declared["Key"], declared["Value"]) in at_put, (
        f"the tag the metrics configuration filters on, {declared!r}, must be one the object actually "
        f"carries; the object's tags are {sorted(at_put)!r}"
    )

    untagged = s3.get_object_tagging(Bucket=bucket, Key="important/untagged.txt")
    assert untagged.get("TagSet") == [], (
        f"an untagged object must report TagSet as PRESENT AND EMPTY, not absent — the opposite "
        f"convention from the metrics configuration list, which omits its key when there is nothing "
        f"to report; GetObjectTagging returned "
        f"{ {k: v for k, v in untagged.items() if k != 'ResponseMetadata'}!r }"
    )


def _tagset(s3, bucket: str, key: str) -> set[tuple[str, str]]:
    """An object's tags as a SET of (key, value).

    S3 may return header-written tags in a different order from the one they were written in.
    """
    return {(t["Key"], t["Value"])
            for t in s3.get_object_tagging(Bucket=bucket, Key=key).get("TagSet") or []}


def _keys(s3, bucket: str) -> list[str]:
    """Every key in the bucket, sorted, across all ListObjectsV2 pages."""
    keys: list[str] = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys += [o["Key"] for o in page.get("Contents") or []]
    return sorted(keys)


def _new_bucket(ctx, s3, prefix: str) -> str:
    """A uniquely-named bucket whose empty-and-delete teardown is registered immediately."""
    name = ctx.unique_name(prefix)
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object VERSION and delete marker, then the bucket."""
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
    except Exception as exc:  # noqa: BLE001
        if "NoSuchBucket" not in str(exc):
            raise RuntimeError(f"could not delete bucket {bucket}: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
