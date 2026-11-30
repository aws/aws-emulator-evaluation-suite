"""get-object-language-and-encoding-overrides-leave-stored-metadata."""

from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-object-language-and-encoding-overrides-leave-stored-metadata"
GROUP = "response-overrides"
SERVICES = ["s3"]

_TEXT = b"Guten Tag, response headers can be rewritten per request.\n"


def _safe_undo(undo, *gone_codes: str):
    """A teardown that ignores only the resource's own not-found codes."""

    def _go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _clear(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """GetObject's response-content-language and response-content-encoding rewrite only that
    response's headers; the object's stored metadata and bytes stay as they were written.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-respover-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_safe_undo(lambda: _clear(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_object(
        Bucket=bucket, Key="greeting.txt", Body=_TEXT, ContentType="text/plain", ContentLanguage="en"
    )

    plain = s3.get_object(Bucket=bucket, Key="greeting.txt")
    assert plain.get("ContentLanguage") == "en", (
        f"an unmodified read reports Content-Language {plain.get('ContentLanguage')!r}, expected 'en'"
    )
    assert plain.get("ContentEncoding") is None, (
        f"an object stored without an encoding reads back Content-Encoding {plain.get('ContentEncoding')!r}"
    )
    plain["Body"].read()

    rewritten = s3.get_object(
        Bucket=bucket,
        Key="greeting.txt",
        ResponseContentLanguage="de-DE",
        ResponseContentEncoding="identity",
    )
    got = (rewritten.get("ContentLanguage"), rewritten.get("ContentEncoding"), rewritten.get("ContentType"))
    assert got == ("de-DE", "identity", "text/plain"), (
        f"the overriding read answered (language, encoding, type) {got!r}, "
        "expected ('de-DE', 'identity', 'text/plain')"
    )
    served = rewritten["Body"].read()
    assert served == _TEXT, f"the overriding read served {served!r}, expected the stored bytes"

    stored = s3.head_object(Bucket=bucket, Key="greeting.txt")
    kept = (stored.get("ContentLanguage"), stored.get("ContentEncoding"), stored["ContentLength"])
    assert kept == ("en", None, len(_TEXT)), (
        f"after an overriding read the object's own metadata is {kept!r}, expected ('en', None, {len(_TEXT)})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
