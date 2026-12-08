"""put-object-tagging-checksum-algorithm-outside-enum-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tagging-checksum-algorithm-outside-enum-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_ALGORITHM_HEADER = "x-amz-sdk-checksum-algorithm"
_CRC32_HEADER = "x-amz-checksum-crc32"
_OUTSIDE_ENUM = "SHA384"


def _tag_set(key: str, value: str) -> dict:
    return {"TagSet": [{"Key": key, "Value": value}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """Code, message and HTTP status ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code", ""), err.get("Message", ""), status
    raise AssertionError(f"expected the tagging write to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutObjectTagging naming a checksum algorithm outside the enum, beside a valid CRC32 checksum,
    is refused and leaves the tag set unchanged; the listed CRC32 algorithm sent the same way is
    accepted.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObjectTagging.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3-tagalg-")
    key = "records/entry.txt"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    s3.put_object(Bucket=bucket, Key=key, Body=b"tagged entry")
    ctx.on_cleanup(
        _teardown(lambda: s3.delete_object(Bucket=bucket, Key=key), "NoSuchKey", "NoSuchBucket")
    )

    s3.put_object_tagging(
        Bucket=bucket, Key=key, ChecksumAlgorithm="SHA256", Tagging=_tag_set("stage", "review")
    )
    accepted = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert accepted == [{"Key": "stage", "Value": "review"}], (
        f"after the SHA256 write the tag set read {accepted!r}"
    )

    # The SDK refuses an algorithm it does not know, so the header is rewritten after the
    # SDK has computed its CRC32 checksum and before the request is signed. Each rewritten
    # request is logged as (algorithm header values, CRC32 checksum header present).
    rewrite = {"value": None}
    sent: list[tuple[list[str], bool]] = []

    def _set_algorithm(request, **_):
        if rewrite["value"] is not None:
            # Header assignment appends; drop the SDK's own value so exactly one is sent.
            del request.headers[_ALGORITHM_HEADER]
            request.headers[_ALGORITHM_HEADER] = rewrite["value"]
            sent.append(
                (
                    list(request.headers.get_all(_ALGORITHM_HEADER) or []),
                    bool(request.headers.get(_CRC32_HEADER)),
                )
            )

    def _rewritten_write(algorithm: str, value: str):
        rewrite["value"] = algorithm
        try:
            return s3.put_object_tagging(Bucket=bucket, Key=key, Tagging=_tag_set("stage", value))
        finally:
            rewrite["value"] = None

    s3.meta.events.register_first("before-sign.s3.PutObjectTagging", _set_algorithm)
    try:
        _rewritten_write("CRC32", "approved")
        neighbour = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
        assert neighbour == [{"Key": "stage", "Value": "approved"}], (
            f"after the rewritten CRC32 write the tag set read {neighbour!r}"
        )
        code, message, status = _refusal(lambda: _rewritten_write(_OUTSIDE_ENUM, "final"))
    finally:
        s3.meta.events.unregister("before-sign.s3.PutObjectTagging", _set_algorithm)

    assert sent == [(["CRC32"], True), ([_OUTSIDE_ENUM], True)], (
        "each rewritten write should send one algorithm header beside a CRC32 checksum header; "
        f"sent {sent!r}"
    )
    assert (code, status) == ("InvalidRequest", 400), (
        f"the out-of-enum algorithm was refused with {code!r} {message!r}, HTTP {status!r}"
    )
    assert message == "Value for x-amz-sdk-checksum-algorithm header is invalid.", (
        f"the refusal message was {message!r}"
    )

    after = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    assert after == [{"Key": "stage", "Value": "approved"}], (
        f"the refused write changed the tag set to {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
