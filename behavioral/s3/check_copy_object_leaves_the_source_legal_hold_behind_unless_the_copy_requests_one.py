"""copy-object-leaves-the-source-legal-hold-behind-unless-the-copy-requests-one."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-object-leaves-the-source-legal-hold-behind-unless-the-copy-requests-one"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_LOCK = ("NoSuchObjectLockConfiguration", "The specified object does not have a ObjectLock configuration")
_LOCKED = ("AccessDenied", "Access Denied because object protected by object lock.")


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _release_and_drop(s3, bucket: str) -> None:
    """Lift any legal hold on each version, delete every version and marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []):
            s3.put_object_legal_hold(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                                     LegalHold={"Status": "OFF"})
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
        for m in page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=m["Key"], VersionId=m["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an acceptance is a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _hold(s3, bucket: str, key: str, version: str) -> str:
    return s3.get_object_legal_hold(Bucket=bucket, Key=key, VersionId=version)["LegalHold"]["Status"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A legal hold put on a version stays on that version: a CopyObject of it carries no hold and
    deletes freely, while a copy asking ObjectLockLegalHoldStatus ON reads back ON and refuses deletion.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lhc-")
    create = {"Bucket": bucket, "ObjectLockEnabledForBucket": True}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda b=bucket: _release_and_drop(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = b"evidence held for review\n"
    src_v = s3.put_object(Bucket=bucket, Key="source.txt", Body=body)["VersionId"]
    s3.put_object_legal_hold(Bucket=bucket, Key="source.txt", VersionId=src_v,
                             LegalHold={"Status": "ON"})
    assert _hold(s3, bucket, "source.txt", src_v) == "ON", "the source's legal hold did not read back ON"

    plain = s3.copy_object(Bucket=bucket, Key="plain-copy.txt",
                           CopySource={"Bucket": bucket, "Key": "source.txt", "VersionId": src_v})
    plain_v = plain["VersionId"]
    plain_head = s3.head_object(Bucket=bucket, Key="plain-copy.txt", VersionId=plain_v)
    assert "ObjectLockLegalHoldStatus" not in plain_head, (
        f"a copy made without lock headers reports legal hold {plain_head.get('ObjectLockLegalHoldStatus')!r}")
    got = _refusal(lambda: s3.get_object_legal_hold(Bucket=bucket, Key="plain-copy.txt", VersionId=plain_v))
    assert got == _NO_LOCK, f"GetObjectLegalHold on the unheld copy gave {got!r}, expected {_NO_LOCK!r}"

    held = s3.copy_object(Bucket=bucket, Key="held-copy.txt", ObjectLockLegalHoldStatus="ON",
                          CopySource={"Bucket": bucket, "Key": "source.txt", "VersionId": src_v})
    held_v = held["VersionId"]
    assert _hold(s3, bucket, "held-copy.txt", held_v) == "ON", "the copy that asked for a hold reads it back other than ON"
    held_head = s3.head_object(Bucket=bucket, Key="held-copy.txt", VersionId=held_v)
    assert held_head.get("ObjectLockLegalHoldStatus") == "ON", (
        f"HeadObject on the held copy reports {held_head.get('ObjectLockLegalHoldStatus')!r}")

    got = _refusal(lambda: s3.delete_object(Bucket=bucket, Key="held-copy.txt", VersionId=held_v))
    assert got == _LOCKED, f"deleting the held copy's version gave {got!r}, expected {_LOCKED!r}"
    assert s3.get_object(Bucket=bucket, Key="held-copy.txt", VersionId=held_v)["Body"].read() == body, (
        "the held copy's bytes changed after the refused delete")

    s3.delete_object(Bucket=bucket, Key="plain-copy.txt", VersionId=plain_v)
    listed = [v["VersionId"] for page in s3.get_paginator("list_object_versions").paginate(
        Bucket=bucket, Prefix="plain-copy.txt") for v in page.get("Versions", [])]
    assert plain_v not in listed, "the unheld copy's version survived its delete"

    s3.put_object_legal_hold(Bucket=bucket, Key="held-copy.txt", VersionId=held_v,
                             LegalHold={"Status": "OFF"})
    assert _hold(s3, bucket, "held-copy.txt", held_v) == "OFF", "the held copy's hold did not read back OFF"
    assert _hold(s3, bucket, "source.txt", src_v) == "ON", "releasing the copy's hold changed the source's hold"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
