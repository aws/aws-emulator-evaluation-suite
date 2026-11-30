"""metadata-configuration-unlisted-checksum-algorithm-hint-ignored."""
from __future__ import annotations

import base64
import time
import zlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-configuration-unlisted-checksum-algorithm-hint-ignored"
GROUP = "metadata-validation"
SERVICES = ["s3"]

_HEADER = "x-amz-sdk-checksum-algorithm"
_CRC_HEADER = "x-amz-checksum-crc32"
_CONFIG = {"JournalTableConfiguration": {"RecordExpiration": {"Expiration": "DISABLED"}}}


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _remove_configuration(ctx, s3, bucket: str) -> None:
    """Delete the configuration, then the journal table it created, which outlives it."""
    try:
        res = s3.get_bucket_metadata_configuration(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] in ("MetadataConfigurationNotFound", "NoSuchBucket"):
            return
        raise
    dest = res["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"][
        "DestinationResult"
    ]
    _teardown(
        lambda: s3.delete_bucket_metadata_configuration(Bucket=bucket),
        "MetadataConfigurationNotFound", "NoSuchBucket",
    )()
    tables = ctx.client("s3tables")
    _teardown(
        lambda: tables.delete_table(
            tableBucketARN=dest["TableBucketArn"], namespace=dest["TableNamespace"], name="journal"
        ),
        "NotFoundException",
    )()


def _journal(s3, bucket: str, budget_s: float) -> dict:
    """The journal table result once it leaves CREATING, polled within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        res = s3.get_bucket_metadata_configuration(Bucket=bucket)
        journal = res["GetBucketMetadataConfigurationResult"]["MetadataConfigurationResult"][
            "JournalTableConfigurationResult"
        ]
        if journal["TableStatus"] != "CREATING" or time.monotonic() > deadline:
            return journal
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A metadata configuration request whose checksum algorithm hint names no documented algorithm,
    beside a valid CRC32 checksum, is accepted, while the same request with a CRC32 that does not
    match the body is refused: the checksum itself is what S3 verifies.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity-upload.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-behav-s3mdh-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    # The SDK refuses an unlisted algorithm before sending, so the hint is rewritten after the
    # CRC32 checksum is computed. While ``corrupt`` is set the checksum is replaced by one that
    # does not match the body. What went out is kept as (hint, checksum, CRC32 of the body).
    corrupt = [True]
    sent: list[tuple[str, str, str]] = []

    def _header(request, name: str) -> str:
        value = request.headers.get(name)
        return value.decode() if isinstance(value, bytes) else value

    def _rewrite(request, **_):
        request.headers.replace_header(_HEADER, "SHA3")
        if corrupt[0]:
            wrong = (zlib.crc32(request.body) ^ 1).to_bytes(4, "big")
            request.headers.replace_header(_CRC_HEADER, base64.b64encode(wrong).decode())

    def _seen(request, **_):
        body_crc = base64.b64encode(zlib.crc32(request.body).to_bytes(4, "big")).decode()
        sent.append((_header(request, _HEADER), _header(request, _CRC_HEADER), body_crc))

    def _create() -> None:
        s3.create_bucket_metadata_configuration(
            Bucket=bucket, MetadataConfiguration=_CONFIG, ChecksumAlgorithm="CRC32"
        )

    ctx.on_cleanup(lambda: _remove_configuration(ctx, s3, bucket))
    s3.meta.events.register("before-sign.s3.CreateBucketMetadataConfiguration", _rewrite)
    s3.meta.events.register("before-send.s3.CreateBucketMetadataConfiguration", _seen)
    try:
        try:
            _create()
        except ClientError as exc:
            code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        else:
            raise AssertionError("a CRC32 checksum that does not match the body was accepted")
        assert len(sent) == 1, f"the mismatched request went out {len(sent)} times"
        hint, crc, body_crc = sent[0]
        assert hint == "SHA3", f"the checksum algorithm hint went out as {hint!r}"
        assert crc and crc != body_crc, f"the mismatched CRC32 went out as {crc!r}"
        assert code == "BadDigest", f"a mismatched CRC32 beside the unlisted hint answered {code!r} ({msg!r})"
        assert msg == "The CRC32 you specified did not match the calculated checksum.", (
            f"a mismatched CRC32 beside the unlisted hint answered the message {msg!r}"
        )
        try:
            s3.get_bucket_metadata_configuration(Bucket=bucket)
        except ClientError as exc:
            code, msg = exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        else:
            raise AssertionError("the refused request left a metadata configuration behind")
        assert code == "MetadataConfigurationNotFound", (
            f"reading the configuration after the refusal answered {code!r} ({msg!r})"
        )
        assert msg == "The metadata configuration was not found", (
            f"reading the configuration after the refusal answered the message {msg!r}"
        )

        corrupt[0] = False
        sent.clear()
        _create()
    finally:
        s3.meta.events.unregister("before-sign.s3.CreateBucketMetadataConfiguration", _rewrite)
        s3.meta.events.unregister("before-send.s3.CreateBucketMetadataConfiguration", _seen)
    assert len(sent) == 1, f"the accepted request went out {len(sent)} times"
    hint, crc, body_crc = sent[0]
    assert hint == "SHA3", f"the checksum algorithm hint went out as {hint!r}"
    assert crc == body_crc, f"the CRC32 went out as {crc!r}, the body's CRC32 is {body_crc!r}"

    journal = _journal(s3, bucket, max(30.0, _time_left(ctx) - 60))
    assert journal["TableStatus"] == "ACTIVE", f"the journal table settled in {journal['TableStatus']!r}"
    assert journal["TableName"] == "journal", f"the journal table is named {journal['TableName']!r}"
    assert journal["RecordExpiration"] == {"Expiration": "DISABLED"}, (
        f"the journal record expiration read back as {journal['RecordExpiration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
