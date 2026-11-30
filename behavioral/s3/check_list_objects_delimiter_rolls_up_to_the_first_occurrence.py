"""list-objects-delimiter-rolls-up-to-the-first-occurrence."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-objects-delimiter-rolls-up-to-the-first-occurrence"
GROUP = "listing"
SERVICES = ["s3"]

# Keys holding the delimiter zero, one or several times, at the start, and doubled.
_KEYS = ("-lead", "a-b-c.txt", "a-b.txt", "a-z", "ab-c", "ab-d-e", "plain", "x--y")


def _new_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-lsdelim-")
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


def _listing(s3, bucket: str, **params) -> tuple[list, list, dict]:
    """(CommonPrefixes, Contents keys, raw page) of one ListObjects page."""
    page = s3.list_objects(Bucket=bucket, **params)
    assert page["IsTruncated"] is False, f"ListObjects {params!r} was truncated: {page!r}"
    prefixes = [p["Prefix"] for p in page.get("CommonPrefixes", [])]
    keys = [o["Key"] for o in page.get("Contents", [])]
    return prefixes, keys, page


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListObjects with a delimiter rolls each key up to one CommonPrefixes entry cut just past the
    delimiter's first occurrence after the prefix, for a non-slash, a leading and a two-character
    delimiter, and lists keys without one in Contents.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-prefixes.html
    """
    s3 = ctx.client("s3")
    bucket = _new_bucket(ctx, s3)
    for key in _KEYS:
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode())

    flat = [o["Key"] for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket)
            for o in page.get("Contents", [])]
    assert flat == sorted(_KEYS), f"the undelimited listing read {flat!r}"

    prefixes, keys, page = _listing(s3, bucket, Delimiter="-")
    assert prefixes == ["-", "a-", "ab-", "x-"] and keys == ["plain"], (
        f"Delimiter '-' should roll up to '-', 'a-', 'ab-' and 'x-' and leave 'plain'; got "
        f"{prefixes!r} and {keys!r}"
    )
    assert page["Delimiter"] == "-", f"the response echoed Delimiter {page.get('Delimiter')!r}"

    prefixes, keys, _ = _listing(s3, bucket, Prefix="a-", Delimiter="-")
    assert (prefixes, keys) == (["a-b-"], ["a-b.txt", "a-z"]), (
        f"Prefix 'a-' with Delimiter '-' gave prefixes {prefixes!r} and keys {keys!r}; the roll-up "
        "starts after the prefix"
    )

    prefixes, keys, _ = _listing(s3, bucket, Delimiter="--")
    assert (prefixes, keys) == (
        ["x--"],
        ["-lead", "a-b-c.txt", "a-b.txt", "a-z", "ab-c", "ab-d-e", "plain"],
    ), (
        f"only 'x--y' holds '--', so Delimiter '--' should give prefix 'x--' and every other key; "
        f"got prefixes {prefixes!r} and keys {keys!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
