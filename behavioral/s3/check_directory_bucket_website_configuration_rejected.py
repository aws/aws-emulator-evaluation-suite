"""directory-bucket-website-configuration-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-website-configuration-rejected"
GROUP = "website"
SERVICES = ["s3"]

_SITE = {"IndexDocument": {"Suffix": "home.html"}, "ErrorDocument": {"Key": "missing.html"}}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _make_directory_bucket(ctx, ec2, ctl) -> str:
    """Create a directory bucket in the first zone of the Region that accepts one."""
    zones = sorted(
        z["ZoneId"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "zone-type", "Values": ["availability-zone"]},
                     {"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    )
    base = ctx.unique_name("sim2real-dirsite-")[:30].rstrip("-")
    refused = []
    for zone in zones:
        name = f"{base}--{zone}--x-s3"
        try:
            ctl.create_bucket(
                Bucket=name,
                CreateBucketConfiguration={
                    "Location": {"Type": "AvailabilityZone", "Name": zone},
                    "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
                },
            )
        except ClientError as exc:
            refused.append((zone, exc.response["Error"].get("Code")))
            continue
        ctx.on_cleanup(_teardown(lambda b=name: ctl.delete_bucket(Bucket=b), "NoSuchBucket"))
        return name
    raise AssertionError(f"no zone of {ctx.region} accepted a directory bucket: {refused!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Directory buckets do not host static websites: PutBucketWebsite and GetBucketWebsite are
    refused on one, while the same configuration round-trips on a general purpose bucket.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutBucketWebsite.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetBucketWebsite.html
    """
    s3 = ctx.client("s3")
    ctl = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    ec2 = ctx.client("ec2")

    general = ctx.unique_name("sim2real-gpsite-")
    params = {"Bucket": general}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=general), "NoSuchBucket"))

    s3.put_bucket_website(Bucket=general, WebsiteConfiguration=_SITE)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket_website(Bucket=general), "NoSuchBucket"))
    site = s3.get_bucket_website(Bucket=general)
    assert site.get("IndexDocument") == _SITE["IndexDocument"], (
        f"general purpose bucket website index read back as {site.get('IndexDocument')!r}"
    )
    assert site.get("ErrorDocument") == _SITE["ErrorDocument"], (
        f"general purpose bucket website error document read back as {site.get('ErrorDocument')!r}"
    )

    directory = _make_directory_bucket(ctx, ec2, ctl)

    put_code, put_message = _refusal(
        lambda: ctl.put_bucket_website(Bucket=directory, WebsiteConfiguration=_SITE)
    )
    assert put_code == "NotImplemented", f"PutBucketWebsite on a directory bucket gave {put_code!r}"
    assert put_message == (
        "The information you provided implies functionality that is not implemented."
    ), f"PutBucketWebsite on a directory bucket said {put_message!r}"

    get_code, get_message = _refusal(lambda: ctl.get_bucket_website(Bucket=directory))
    assert get_code == "MethodNotAllowed", f"GetBucketWebsite on a directory bucket gave {get_code!r}"
    assert get_message == "The specified method is not allowed against this resource.", (
        f"GetBucketWebsite on a directory bucket said {get_message!r}"
    )

    names = {
        b["Name"]
        for page in ctl.get_paginator("list_directory_buckets").paginate()
        for b in page.get("Buckets", [])
    }
    assert directory in names, (
        f"the refused directory bucket is missing from ListDirectoryBuckets ({len(names)} listed)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
