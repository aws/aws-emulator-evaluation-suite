"""restore-object-with-a-mismatched-md5-checksum-rejected."""
from __future__ import annotations

import base64
import hashlib

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "restore-object-with-a-mismatched-md5-checksum-rejected"
GROUP = "archive_restore"
SERVICES = ["s3"]

_RESTORE = {"Days": 1, "GlacierJobParameters": {"Tier": "Standard"}}
_RESTORE_XML = (
    b'<RestoreRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Days>1</Days>'
    b"<GlacierJobParameters><Tier>Standard</Tier></GlacierJobParameters></RestoreRequest>"
)


def _md5_b64(data: bytes) -> str:
    return base64.b64encode(hashlib.md5(data).digest()).decode("ascii")


def _make_bucket(ctx, s3, name: str) -> None:
    params = {"Bucket": name}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object in ``bucket``, then the bucket; a bucket already gone is fine.

    Deleting an archived object ends any restore still in progress on it.
    """
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _expect_refusal(fn, code: str, message: str, context: str) -> None:
    """Assert ``fn`` is refused with exactly ``code`` and ``message``; a success fails too."""
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
        assert got == (code, message), f"{context} answered {got!r}, want {(code, message)!r}"
        return
    raise AssertionError(f"{context} was accepted, expected {code}: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """RestoreObject sent with ChecksumAlgorithm MD5 checks x-amz-checksum-md5 against its body: a
    wrong digest is refused with BadDigest and starts no restore; the true digest starts one.
    """
    digest = {}

    def _stamp(request, **_):
        request.headers["x-amz-sdk-checksum-algorithm"] = "MD5"
        request.headers["x-amz-checksum-md5"] = digest["value"]

    s3 = ctx.client("s3")
    restorer = ctx.client("s3", config=Config(request_checksum_calculation="when_required"))
    restorer.meta.events.register("before-sign.s3.RestoreObject", _stamp)

    bucket = ctx.unique_name("sim2real-rstmd5-")
    _make_bucket(ctx, s3, bucket)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    key = "archive/quarter-3-close.txt"
    content = b"quarter three closing balances: 18 ledgers reconciled\n"
    s3.put_object(Bucket=bucket, Key=key, Body=content, StorageClass="GLACIER")
    before = s3.head_object(Bucket=bucket, Key=key)
    assert before.get("StorageClass") == "GLACIER", (
        f"the archived object reports StorageClass={before.get('StorageClass')!r}"
    )
    assert "Restore" not in before, f"a fresh archived object already shows {before['Restore']!r}"

    digest["value"] = _md5_b64(_RESTORE_XML + b" ")
    _expect_refusal(
        lambda: restorer.restore_object(Bucket=bucket, Key=key, RestoreRequest=_RESTORE),
        "BadDigest", "The MD5 you specified did not match the calculated checksum.",
        "a RestoreObject whose x-amz-checksum-md5 is not its body's MD5",
    )
    after_refusal = s3.head_object(Bucket=bucket, Key=key)
    assert "Restore" not in after_refusal, (
        f"the refused restore still started one: HeadObject shows {after_refusal['Restore']!r}"
    )

    digest["value"] = _md5_b64(_RESTORE_XML)
    accepted = restorer.restore_object(Bucket=bucket, Key=key, RestoreRequest=_RESTORE)
    status = accepted["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 202, f"the restore carrying its body's true MD5 answered HTTP {status!r}"

    restore = s3.head_object(Bucket=bucket, Key=key).get("Restore", "")
    assert restore.startswith(('ongoing-request="true"', 'ongoing-request="false"')), (
        f"after the accepted restore HeadObject shows Restore={restore!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
