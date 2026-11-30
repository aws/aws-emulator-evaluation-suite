"""s3-self-copy-changing-only-the-website-redirect-location-is-accepted."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "s3-self-copy-changing-only-the-website-redirect-location-is-accepted"
GROUP = "website-hosting"
SERVICES = ["s3"]


_BODY = b"<html><body>landing</body></html>"
_META = {"page": "landing"}
_SELF_COPY_REFUSED = (
    "InvalidRequest",
    "This copy request is illegal because it is trying to copy an object to itself without "
    "changing the object's metadata, storage class, website redirect location or encryption "
    "attributes.",
)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A copy of an object onto itself that changes nothing is refused InvalidRequest, but one whose
    only change is the website redirect location is accepted and keeps the bytes and metadata.
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, "sim2real-webself-")
    s3.put_object(Bucket=bucket, Key="index.html", Body=_BODY, ContentType="text/html", Metadata=_META)
    source = {"Bucket": bucket, "Key": "index.html"}

    refused = _rejection(lambda: s3.copy_object(Bucket=bucket, Key="index.html", CopySource=source,
                                                MetadataDirective="COPY"))
    assert refused == _SELF_COPY_REFUSED, f"an unchanged self-copy must be refused; got {refused!r}"
    unchanged = s3.head_object(Bucket=bucket, Key="index.html")
    assert "WebsiteRedirectLocation" not in unchanged, (
        f"the refused copy must not add a redirect; got {unchanged.get('WebsiteRedirectLocation')!r}"
    )

    s3.copy_object(Bucket=bucket, Key="index.html", CopySource=source, MetadataDirective="COPY",
                   WebsiteRedirectLocation="/moved.html")
    head = s3.head_object(Bucket=bucket, Key="index.html")
    got = (head.get("WebsiteRedirectLocation"), head.get("ContentType"), head.get("Metadata"))
    assert got == ("/moved.html", "text/html", _META), (
        f"the redirect-only self-copy must set the redirect and keep Content-Type and metadata; "
        f"got {got!r}"
    )
    body = s3.get_object(Bucket=bucket, Key="index.html")["Body"].read()
    assert body == _BODY, f"the self-copy must keep the object bytes; got {body!r}"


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



def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; raises itself when the call SUCCEEDS."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call succeeded where real AWS rejects it; it returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
