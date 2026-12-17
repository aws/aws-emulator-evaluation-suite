"""list-resources-unlistable-type-rejected-beside-native-bucket-listing."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-resources-unlistable-type-rejected-beside-native-bucket-listing"
GROUP = "discovery"
SERVICES = ["cloudcontrol", "s3"]

BUCKET_TYPE = "AWS::S3::Bucket"
# Its registry schema declares create, read, update and delete handlers but no list handler.
UNLISTABLE_TYPE = "AWS::MediaTailor::ChannelPolicy"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the ``not_found`` codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


def _rejection(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it returned {out!r}")


def _listed_buckets(cc) -> set:
    """Every AWS::S3::Bucket identifier ListResources reports, all pages."""
    seen: set = set()
    kwargs = {"TypeName": BUCKET_TYPE}
    for _ in range(50):
        page = cc.list_resources(**kwargs)
        assert page["TypeName"] == BUCKET_TYPE, f"ListResources answered for {page['TypeName']!r}"
        seen.update(d["Identifier"] for d in page["ResourceDescriptions"])
        token = page.get("NextToken")
        if not token:
            return seen
        kwargs["NextToken"] = token
    raise AssertionError("ListResources kept returning a NextToken after 50 pages")


def _until_listed(cc, bucket: str, budget_s: float) -> set:
    deadline = time.monotonic() + budget_s
    while True:
        seen = _listed_buckets(cc)
        if bucket in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"ListResources never reported the bucket in {budget_s}s ({len(seen)} listed)")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListResources on a type with no list handler (AWS::MediaTailor::ChannelPolicy) is
    UnsupportedActionException, while AWS::S3::Bucket lists a bucket S3 itself created.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/supported-resources.html
    """
    s3 = ctx.client("s3")
    cc = ctx.client("cloudcontrol")
    bucket = ctx.unique_name("sim2real-xsvc-cclist-").lower()

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    left = ctx.time_left()
    left = 200.0 if left is None else left
    _until_listed(cc, bucket, max(10.0, min(120.0, left - 60.0)))

    read = cc.get_resource(TypeName=BUCKET_TYPE, Identifier=bucket)["ResourceDescription"]
    assert read["Identifier"] == bucket, f"GetResource answered for {read['Identifier']!r}"
    props = json.loads(read["Properties"])
    assert props.get("BucketName") == bucket, (
        f"GetResource reports BucketName {props.get('BucketName')!r} for the S3-created bucket"
    )

    got = _rejection(lambda: cc.list_resources(TypeName=UNLISTABLE_TYPE))
    want = ("UnsupportedActionException",
            f"Resource type {UNLISTABLE_TYPE} does not support LIST action")
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
