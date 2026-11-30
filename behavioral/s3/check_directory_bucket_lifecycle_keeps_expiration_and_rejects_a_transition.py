"""directory-bucket-lifecycle-keeps-expiration-and-rejects-a-transition."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-keeps-expiration-and-rejects-a-transition"
GROUP = "directory-buckets"
SERVICES = ["s3"]

# Availability Zone IDs are the same in every account; a directory bucket's name carries one.
_ZONE_BY_REGION = {"us-west-2": "usw2-az1", "us-east-1": "use1-az4"}

_EXPIRE = {
    "ID": "expire-scratch",
    "Filter": {"Prefix": "scratch/"},
    "Status": "Enabled",
    "Expiration": {"Days": 7},
    "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": 3},
}
_TRANSITION = {
    "ID": "tier-scratch",
    "Filter": {"Prefix": "scratch/"},
    "Status": "Enabled",
    "Transitions": [{"Days": 30, "StorageClass": "STANDARD_IA"}],
}


def _control(ctx):
    """An S3 client for bucket-level directory bucket calls, which take no Express session."""
    return ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))


def _refusal(fn):
    """(Error.Code, Error.Message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _teardown(undo, *not_found):
    """Run ``undo``; only the named not-found codes mean the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rule_view(rule):
    """The fields a rule was written with, as the read returns them."""
    return {k: rule.get(k) for k in ("ID", "Filter", "Status", "Expiration",
                                     "AbortIncompleteMultipartUpload", "Transitions")}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A directory bucket stores an expiration lifecycle rule but refuses a storage-class
    transition, leaving the stored rule as it was; deleting the configuration removes it.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-buckets-objects-lifecycle.html
    """
    zone = _ZONE_BY_REGION.get(ctx.region)
    assert zone, f"no directory bucket Availability Zone is known for region {ctx.region!r}"
    control = _control(ctx)
    bucket = f"{ctx.unique_name('sim2real-dirlc-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket(Bucket=bucket), "NoSuchBucket"))

    control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_EXPIRE]})
    ctx.on_cleanup(_teardown(lambda: control.delete_bucket_lifecycle(Bucket=bucket),
                             "NoSuchBucket"))
    stored = control.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [_rule_view(r) for r in stored] == [_rule_view(_EXPIRE)], (
        f"the expiration rule read back as {stored!r}"
    )

    got = _refusal(lambda: control.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration={"Rules": [_TRANSITION]}))
    refused = ("NotImplemented",
               "Transition rules are not supported in S3 Express lifecycle configurations.")
    assert got == refused, (
        f"a transition rule on a directory bucket was answered {got!r}"
    )

    kept = control.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [_rule_view(r) for r in kept] == [_rule_view(_EXPIRE)], (
        f"the refused transition changed the stored rules to {kept!r}"
    )

    control.delete_bucket_lifecycle(Bucket=bucket)
    gone = _refusal(lambda: control.get_bucket_lifecycle_configuration(Bucket=bucket))
    assert gone == ("NoSuchLifecycleConfiguration", "The bucket lifecycle configuration does not exist"), (
        f"reading the deleted lifecycle configuration was answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
