"""put-object-encoded-word-metadata-spellings-read-back-as-one-value."""
from __future__ import annotations

import email.header

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-encoded-word-metadata-spellings-read-back-as-one-value"
GROUP = "object-metadata"
SERVICES = ["s3"]

_TEXT = "café"
_Q_WORD = "=?UTF-8?Q?caf=C3=A9?="
_B_WORD = "=?UTF-8?B?Y2Fmw6k=?="


def _attempts(ctx) -> int:
    """Waiter attempts at one second apart that fit the remaining budget, never fewer than one."""
    return max(1, min(20, int(ctx.time_left()) - 5))


def _gone(delete, confirm, *not_found: str):
    """A cleanup that deletes, then waits until a read no longer finds the resource.

    A failed delete raises unless its code is one of ``not_found``.
    """

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
        confirm()

    return go


def _text_of(value: str) -> str:
    """The text an RFC 2047 header value stands for."""
    return str(email.header.make_header(email.header.decode_header(value)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Q and B encoded-word spellings of one non-ASCII metadata text read back as one value, and
    that value stands for the text; an ASCII-only value reads back verbatim.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingMetadata.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mdword-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_gone(
        lambda: s3.delete_bucket(Bucket=bucket),
        lambda: s3.get_waiter("bucket_not_exists").wait(
            Bucket=bucket, WaiterConfig={"Delay": 1, "MaxAttempts": _attempts(ctx)}),
        "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    label = {}
    for key, value in (("ascii", "AMAZONS3"), ("q-spelling", _Q_WORD), ("b-spelling", _B_WORD)):
        s3.put_object(Bucket=bucket, Key=key, Body=key.encode(), Metadata={"label": value})
        ctx.on_cleanup(_gone(
            lambda k=key: s3.delete_object(Bucket=bucket, Key=k),
            lambda k=key: s3.get_waiter("object_not_exists").wait(
                Bucket=bucket, Key=k, WaiterConfig={"Delay": 1, "MaxAttempts": _attempts(ctx)}),
            "NoSuchKey"))
        meta = s3.head_object(Bucket=bucket, Key=key)["Metadata"]
        assert sorted(meta) == ["label"], (
            f"{key}: HeadObject returned metadata keys {sorted(meta)!r}, expected ['label']"
        )
        label[key] = meta["label"]

    assert label["ascii"] == "AMAZONS3", (
        f"the ASCII-only value read back as {label['ascii']!r}, expected 'AMAZONS3'"
    )
    assert label["q-spelling"] == label["b-spelling"], (
        f"the Q spelling read back as {label['q-spelling']!r} and the B spelling of the same "
        f"text as {label['b-spelling']!r}; expected one value for both"
    )
    for key in ("q-spelling", "b-spelling"):
        assert _text_of(label[key]) == _TEXT, (
            f"{key}: the value read back, {label[key]!r}, stands for {_text_of(label[key])!r}, "
            f"expected {_TEXT!r}"
        )

    got = s3.get_object(Bucket=bucket, Key="q-spelling")
    body = got["Body"].read()
    assert body == b"q-spelling", f"GetObject returned body {body!r}, expected b'q-spelling'"
    assert got["Metadata"] == {"label": label["q-spelling"]}, (
        f"GetObject returned metadata {got['Metadata']!r}, expected the HeadObject value "
        f"{label['q-spelling']!r} under 'label'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
