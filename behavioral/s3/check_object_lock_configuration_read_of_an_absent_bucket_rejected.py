"""object-lock-configuration-read-of-an-absent-bucket-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-lock-configuration-read-of-an-absent-bucket-rejected"
GROUP = "object-lock"
SERVICES = ["s3"]

_NO_BUCKET = ("NoSuchBucket", "The specified bucket does not exist")
_NO_LOCK = (
    "ObjectLockConfigurationNotFoundError",
    "Object Lock configuration does not exist for this bucket",
)


def _refusal(call):
    """(code, message) of the error ``call`` raises; a success raises naming its answer."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the read was expected to be refused, but it answered {answer!r}")


def _make_bucket(ctx, s3, name, **extra):
    """Create bucket ``name`` in the run Region, tagged, and register its removal."""
    config = {"Tags": [{"Key": "sim2real", "Value": CHECK}]}
    if ctx.region != "us-east-1":
        config["LocationConstraint"] = ctx.region
    s3.create_bucket(Bucket=name, CreateBucketConfiguration=config, **extra)
    ctx.on_cleanup(lambda: _drop_bucket(s3, name))


def _drop_bucket(s3, name):
    """Delete bucket ``name``; only NoSuchBucket means it is already gone."""
    try:
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _until_refused_as(call, want, budget_s=60.0):
    """Poll ``call`` until it is refused with ``want``; a deleted bucket may still answer briefly."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            call()
            got = "answered"
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            if got == want:
                return got
        if time.monotonic() > deadline:
            return got
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Reading the Object Lock configuration of a bucket that does not exist, never created or
    deleted, is refused NoSuchBucket, unlike a live bucket with or without Object Lock.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html
    """
    s3 = ctx.client("s3")
    locked = ctx.unique_name("sim2real-olk-")
    plain = ctx.unique_name("sim2real-olp-")
    never = ctx.unique_name("sim2real-oln-")

    _make_bucket(ctx, s3, locked, ObjectLockEnabledForBucket=True)
    _make_bucket(ctx, s3, plain)

    # Positive control: the live lock-enabled bucket answers with its configuration.
    conf = s3.get_object_lock_configuration(Bucket=locked)["ObjectLockConfiguration"]
    assert conf == {"ObjectLockEnabled": "Enabled"}, (
        f"a bucket created with Object Lock and no default rule read back {conf!r}"
    )

    # A live bucket without Object Lock is refused differently: the bucket exists.
    got = _refusal(lambda: s3.get_object_lock_configuration(Bucket=plain))
    assert got == _NO_LOCK, f"the live bucket without Object Lock was refused {got!r}, expected {_NO_LOCK!r}"

    got = _refusal(lambda: s3.get_object_lock_configuration(Bucket=never))
    assert got == _NO_BUCKET, f"a never-created bucket name was refused {got!r}, expected {_NO_BUCKET!r}"

    s3.delete_bucket(Bucket=locked)
    got = _until_refused_as(lambda: s3.get_object_lock_configuration(Bucket=locked), _NO_BUCKET)
    assert got == _NO_BUCKET, (
        f"the deleted lock-enabled bucket's configuration read gave {got!r}, expected {_NO_BUCKET!r}"
    )
    got = _refusal(lambda: s3.head_bucket(Bucket=locked))
    assert got == ("404", "Not Found"), f"HeadBucket on the deleted bucket gave {got!r}"

    # The never-created name stays unclaimed: the refusal created nothing.
    got = _refusal(lambda: s3.head_bucket(Bucket=never))
    assert got == ("404", "Not Found"), f"HeadBucket on the never-created name gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
