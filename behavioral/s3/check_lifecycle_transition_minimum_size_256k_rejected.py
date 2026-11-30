"""lifecycle-transition-minimum-size-256k-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "lifecycle-transition-minimum-size-256k-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

_UNKNOWN = "all_storage_classes_256K"


def _fault(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the (empty) bucket; a bucket already gone is fine."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rules(rule_id: str, prefix: str) -> list:
    return [{
        "ID": rule_id,
        "Status": "Enabled",
        "Filter": {"Prefix": prefix},
        "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}],
    }]


def _settled(s3, bucket: str, rule_id: str, size: str, *, attempts: int = 8) -> dict:
    """GetBucketLifecycleConfiguration, polled until it holds only ``rule_id`` with ``size``."""
    last = None
    for n in range(attempts):
        try:
            last = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
            ids = [r["ID"] for r in last["Rules"]]
            if ids == [rule_id] and last.get("TransitionDefaultMinimumObjectSize") == size:
                return last
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchLifecycleConfiguration":
                raise
        time.sleep(min(2 ** n, 8))
    raise AssertionError(f"rule {rule_id!r} with size {size!r} never became visible; last {last!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A TransitionDefaultMinimumObjectSize naming a 256K floor is refused and the stored rules keep
    their value, while the enum's upper-cased spelling is accepted and stored in canonical form.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-lcsize-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": _rules("first", "cold/")},
        TransitionDefaultMinimumObjectSize="varies_by_storage_class",
    )
    _settled(s3, bucket, "first", "varies_by_storage_class")

    # Positive control: the enum matches regardless of case and stores the canonical spelling.
    folded = s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": _rules("second", "warm/")},
        TransitionDefaultMinimumObjectSize="ALL_STORAGE_CLASSES_128K",
    )
    assert folded.get("TransitionDefaultMinimumObjectSize") == "all_storage_classes_128K", (
        "the upper-cased value was answered with "
        f"{folded.get('TransitionDefaultMinimumObjectSize')!r}, expected 'all_storage_classes_128K'"
    )
    _settled(s3, bucket, "second", "all_storage_classes_128K")

    got = _fault(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket,
        LifecycleConfiguration={"Rules": _rules("third", "frozen/")},
        TransitionDefaultMinimumObjectSize=_UNKNOWN,
    ))
    want = ("InvalidRequest", f"Invalid TransitionDefaultMinimumObjectSize found: {_UNKNOWN}")
    assert got == want, f"the 256K value answered {got!r}, expected {want!r}"

    kept = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
    kept_ids = [r["ID"] for r in kept["Rules"]]
    assert kept_ids == ["second"], (
        f"after the refusal the bucket holds rules {kept_ids!r}, expected only 'second'"
    )
    assert kept.get("TransitionDefaultMinimumObjectSize") == "all_storage_classes_128K", (
        "after the refusal the stored minimum size is "
        f"{kept.get('TransitionDefaultMinimumObjectSize')!r}, expected 'all_storage_classes_128K'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
