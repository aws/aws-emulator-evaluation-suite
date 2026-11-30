"""list-objects-url-encoding-type-encodes-keys-prefixes-and-markers."""
from __future__ import annotations

from urllib.parse import quote_plus

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-objects-url-encoding-type-encodes-keys-prefixes-and-markers"
GROUP = "listing"
SERVICES = ["s3"]

# Keys carrying a space, a plus, an ampersand and a non-ASCII letter, two of them under a prefix.
_KEYS = ("café/menu.txt", "dir one/a b.txt", "dir one/c+d.txt", "plain.txt", "top&level.txt")


def _encoded(text: str) -> str:
    """Form encoding: a space becomes '+', a literal '+' becomes %2B, and '/' is kept."""
    return quote_plus(text, safe="/")


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lsenc-")
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)

    def undo() -> None:
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=name):
                for obj in page.get("Contents", []):
                    s3.delete_object(Bucket=name, Key=obj["Key"])
            s3.delete_bucket(Bucket=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(undo)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjects with EncodingType=url form-encodes every key, common prefix, marker and NextMarker
    it returns (a space as '+', a '+' as %2B), and an unencoded Marker resumes after that prefix.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjects.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=b"x")

    whole = s3.list_objects(Bucket=bucket, EncodingType="url")
    assert whole["EncodingType"] == "url", f"the response echoed EncodingType {whole.get('EncodingType')!r}"
    got = [o["Key"] for o in whole.get("Contents", [])]
    assert got == [_encoded(k) for k in _KEYS], f"the url-encoded keys were {got!r}"

    first = s3.list_objects(Bucket=bucket, EncodingType="url", Delimiter="/", MaxKeys=2)
    prefixes = [p["Prefix"] for p in first.get("CommonPrefixes", [])]
    assert prefixes == [_encoded("café/"), _encoded("dir one/")], f"page 1 prefixes were {prefixes!r}"
    assert first["IsTruncated"] is True, f"page 1 IsTruncated was {first['IsTruncated']!r}"
    assert first.get("NextMarker") == _encoded("dir one/"), (
        f"page 1 NextMarker was {first.get('NextMarker')!r}"
    )

    rest = s3.list_objects(
        Bucket=bucket, EncodingType="url", Delimiter="/", Marker="dir one/"
    )
    assert rest.get("Marker") == _encoded("dir one/"), f"page 2 echoed Marker {rest.get('Marker')!r}"
    keys = [o["Key"] for o in rest.get("Contents", [])]
    assert keys == [_encoded("plain.txt"), _encoded("top&level.txt")], f"page 2 keys were {keys!r}"
    assert "CommonPrefixes" not in rest, f"page 2 repeated prefixes {rest.get('CommonPrefixes')!r}"
    assert rest["IsTruncated"] is False, f"page 2 IsTruncated was {rest['IsTruncated']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
