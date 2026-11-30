"""object-retention-is-scoped-to-the-version-it-was-put-on."""
from __future__ import annotations

import datetime
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-retention-is-scoped-to-the-version-it-was-put-on"
GROUP = "object-lock"
SERVICES = ["s3"]

_KEY = "ledger/entry.json"


def _gone_ok(undo, *gone: str):
    """Wrap ``undo`` so only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drain_locked(s3, bucket: str) -> None:
    """Delete each version under governance bypass, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(
                Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"], BypassGovernanceRetention=True
            )
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutObjectRetention on one version sets Mode and RetainUntilDate on that version alone: it reads
    back member by member there, and the newer version of the key carries no retention at all.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-retver-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_gone_ok(lambda: _drain_locked(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    older = s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"entry": 1}').get("VersionId")
    newer = s3.put_object(Bucket=bucket, Key=_KEY, Body=b'{"entry": 2}').get("VersionId")
    for vid in (older, newer):
        # A lock-enabled bucket is versioned, so each write mints a real id, never "null".
        assert isinstance(vid, str) and vid != "null" and re.fullmatch(r"[!-~]+", vid), (
            "PutObject on a lock-enabled bucket returned a VersionId of type "
            f"{type(vid).__name__}, length {len(vid) if isinstance(vid, str) else 0}, "
            "expected a minted printable id other than 'null'"
        )
    assert older != newer, "two writes to a lock-enabled bucket returned the same VersionId"

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    until = now + datetime.timedelta(days=1)
    s3.put_object_retention(
        Bucket=bucket, Key=_KEY, VersionId=older,
        Retention={"Mode": "GOVERNANCE", "RetainUntilDate": until},
    )

    held = s3.get_object_retention(Bucket=bucket, Key=_KEY, VersionId=older)["Retention"]
    assert held.get("Mode") == "GOVERNANCE", f"the retained version reads Mode {held.get('Mode')!r}"
    assert held.get("RetainUntilDate") == until, (
        f"the retained version reads RetainUntilDate {held.get('RetainUntilDate')!r}, expected {until!r}"
    )
    head_old = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=older)
    assert (head_old.get("ObjectLockMode"), head_old.get("ObjectLockRetainUntilDate")) == (
        "GOVERNANCE", until
    ), (
        "HeadObject on the retained version reports "
        f"{(head_old.get('ObjectLockMode'), head_old.get('ObjectLockRetainUntilDate'))!r}"
    )

    want = ("NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration")
    by_id = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key=_KEY, VersionId=newer))
    assert by_id == want, f"GetObjectRetention on the newer version answered {by_id!r}, expected {want!r}"
    latest = _refusal(lambda: s3.get_object_retention(Bucket=bucket, Key=_KEY))
    assert latest == want, f"GetObjectRetention on the current version answered {latest!r}"
    head_new = s3.head_object(Bucket=bucket, Key=_KEY, VersionId=newer)
    assert "ObjectLockMode" not in head_new, (
        f"the newer version picked up ObjectLockMode {head_new.get('ObjectLockMode')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
