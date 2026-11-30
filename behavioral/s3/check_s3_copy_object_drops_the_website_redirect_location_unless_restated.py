"""s3-copy-object-drops-the-website-redirect-location-unless-restated."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-copy-object-drops-the-website-redirect-location-unless-restated"
GROUP = "website-hosting"
SERVICES = ["s3"]


_BODY = b"<html><body>moved</body></html>"
_META = {"page": "legacy"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject with MetadataDirective COPY keeps an object's Content-Type and user metadata but
    not its website redirect location, which reaches the copy only when the request restates it.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-webcp-")
    s3.put_object(Bucket=bucket, Key="old.html", Body=_BODY, ContentType="text/html",
                  Metadata=_META, WebsiteRedirectLocation="/new.html")
    source = s3.head_object(Bucket=bucket, Key="old.html")
    assert source.get("WebsiteRedirectLocation") == "/new.html", (
        f"the source must carry its redirect location; got {source.get('WebsiteRedirectLocation')!r}"
    )

    s3.copy_object(Bucket=bucket, Key="copied.html", MetadataDirective="COPY",
                   CopySource={"Bucket": bucket, "Key": "old.html"})
    copied = s3.head_object(Bucket=bucket, Key="copied.html")
    kept = (copied.get("ContentType"), copied.get("Metadata"))
    assert kept == ("text/html", _META), (
        f"a COPY-directive copy must keep Content-Type and user metadata; got {kept!r}"
    )
    assert "WebsiteRedirectLocation" not in copied, (
        f"the redirect location is not copied by the metadata directive; the copy reports "
        f"{copied.get('WebsiteRedirectLocation')!r}"
    )

    s3.copy_object(Bucket=bucket, Key="restated.html", MetadataDirective="COPY",
                   CopySource={"Bucket": bucket, "Key": "old.html"},
                   WebsiteRedirectLocation="/new.html")
    restated = s3.head_object(Bucket=bucket, Key="restated.html")
    assert restated.get("WebsiteRedirectLocation") == "/new.html", (
        f"a copy that restates the redirect location must carry it; got "
        f"{restated.get('WebsiteRedirectLocation')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="copied.html")["Body"].read()
    assert body == _BODY, f"the copy must hold the source bytes; got {body!r}"


def _new_bucket(ctx, prefix: str, region: str | None = None, **create_kw) -> str:
    """A uniquely-named, tagged bucket whose version-aware teardown is registered at once."""
    region = region or ctx.region
    s3 = ctx.client("s3", region=region)
    name = ctx.unique_name(prefix)
    params = {"Bucket": name, **create_kw}
    # us-east-1 is the one region whose CreateBucket takes no LocationConstraint.
    if region != "us-east-1" and "CreateBucketConfiguration" not in params:
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real-check", "Value": CHECK}]})
    return name


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; raises unless already gone."""
    from botocore.exceptions import ClientError

    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs, "Quiet": True}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s) in {bucket}: {failed[:3]}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
