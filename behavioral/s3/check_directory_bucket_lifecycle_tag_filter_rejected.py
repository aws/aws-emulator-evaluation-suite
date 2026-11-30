"""directory-bucket-lifecycle-tag-filter-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-lifecycle-tag-filter-rejected"
GROUP = "lifecycle"
SERVICES = ["s3"]

# S3 Express One Zone Availability Zone IDs; an ID names the same zone in every account.
_ZONE_ID = {
    "us-east-1": "use1-az5",
    "us-east-2": "use2-az2",
    "us-west-2": "usw2-az4",
    "eu-north-1": "eun1-az3",
    "ap-south-1": "aps1-az3",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the lifecycle to be refused, but it succeeded: {result!r}")


def _expiry(filt: dict) -> dict:
    return {"Rules": [{"ID": "short-lived", "Status": "Enabled", "Filter": filt,
                       "Expiration": {"Days": 7}}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A directory bucket refuses a lifecycle rule filtered by object tag, keeping the prefix-filtered
    rule it accepted before, and still accepts the same rule with a prefix filter afterwards.
    """
    zone = _ZONE_ID.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID is listed for {ctx.region!r}"
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    bucket = f"{ctx.unique_name('sim2real-dbtag-')}--{zone}--x-s3"
    s3.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_expiry({"Prefix": "scratch/"})
    )
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket_lifecycle(Bucket=b), "NoSuchBucket"))
    kept = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert [r["Filter"] for r in kept] == [{"Prefix": "scratch/"}], (
        f"the prefix-filtered rule was stored as {[r['Filter'] for r in kept]!r}"
    )

    got = _refused(lambda: s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_expiry({"Tag": {"Key": "stage", "Value": "temp"}})
    ))
    code, message = got
    assert (code, message) == (
        "NotImplemented", "Tag filters are not supported in S3 Express lifecycle configurations."
    ), f"a tag-filtered rule on a directory bucket answered {got!r}"
    after = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    assert after == kept, f"the refused document changed the stored rules to {after!r}"

    s3.put_bucket_lifecycle_configuration(
        Bucket=bucket, LifecycleConfiguration=_expiry({"Prefix": "temp/"})
    )
    final = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    expected = _expiry({"Prefix": "temp/"})["Rules"]
    assert final == expected, f"the replacement prefix rule was stored as {final!r}, not {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
