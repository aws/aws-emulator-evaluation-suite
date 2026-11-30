"""directory-bucket-base-name-hyphen-at-either-end-rejected."""

from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-base-name-hyphen-at-either-end-rejected"
GROUP = "naming"
SERVICES = ["s3"]

# One Availability Zone ID per Region that serves S3 Express One Zone; zone IDs are physical,
# so the same ID names the same zone in every account.
_EXPRESS_ZONE = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "ap-northeast-1": "apne1-az1",
}

_INVALID_NAME_MESSAGE = "The specified bucket is not valid."


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _create(s3, name: str, zone: str):
    return s3.create_bucket(
        Bucket=name,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"DataRedundancy": "SingleAvailabilityZone", "Type": "Directory"},
        },
    )


def _directory_bucket_names(s3) -> set[str]:
    names: set[str] = set()
    kwargs: dict = {}
    while True:
        page = s3.list_directory_buckets(**kwargs)
        names.update(b["Name"] for b in page.get("Buckets", []))
        token = page.get("ContinuationToken")
        if not token:
            return names
        kwargs = {"ContinuationToken": token}


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A directory bucket base name that starts or ends with a hyphen is refused InvalidBucketName,
    while the same letters without the hyphen create a listable, headable directory bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-naming-rules.html
    """
    zone = _EXPRESS_ZONE.get(ctx.region)
    assert zone, f"no S3 Express One Zone Availability Zone ID is known for region {ctx.region!r}"
    s3 = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    base = ctx.unique_name("sim2real-dbn")
    suffix = f"--{zone}--x-s3"

    good = f"{base}{suffix}"
    _create(s3, good, zone)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=good), "NoSuchBucket"))
    s3.head_bucket(Bucket=good)
    assert good in _directory_bucket_names(s3), "the control directory bucket is not listed"

    leading = f"-{base}{suffix}"
    trailing = f"{base}-{suffix}"
    for name, where in ((leading, "a leading"), (trailing, "a trailing")):
        # Registered before the create in case it is accepted; an invalid name is never a bucket.
        ctx.on_cleanup(
            _teardown(lambda n=name: s3.delete_bucket(Bucket=n), "NoSuchBucket", "InvalidBucketName")
        )
        got = _refusal(lambda n=name: _create(s3, n, zone))
        assert got == ("InvalidBucketName", _INVALID_NAME_MESSAGE), (
            f"a base name with {where} hyphen should be refused InvalidBucketName with "
            f"{_INVALID_NAME_MESSAGE!r}; got {got!r}"
        )

    listed = _directory_bucket_names(s3)
    assert good in listed, "the control directory bucket disappeared from the listing"
    stray = sorted(n for n in (leading, trailing) if n in listed)
    assert stray == [], f"refused names were created anyway: {len(stray)} listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
