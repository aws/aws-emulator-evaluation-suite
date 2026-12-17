"""storage-location-bucket-default-encryption-applies-to-uploaded-objects."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "storage-location-bucket-default-encryption-applies-to-uploaded-objects"
GROUP = "storage-bucket"
SERVICES = ["elasticbeanstalk", "s3"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """The bucket CreateStorageLocation names is elasticbeanstalk-<region>-<account> in the
    caller's Region with SSE-S3 default encryption, which S3 applies to an object put with no SSE.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.S3.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = eb.create_storage_location()["S3Bucket"]
    wanted = f"elasticbeanstalk-{ctx.region}-{ctx.account}"
    assert bucket == wanted, f"CreateStorageLocation named {bucket!r}, expected {wanted!r}"

    # GetBucketLocation reports us-east-1 as an empty constraint.
    constraint = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    expected_constraint = None if ctx.region == "us-east-1" else ctx.region
    assert constraint == expected_constraint, (
        f"storage bucket LocationConstraint is {constraint!r}, expected {expected_constraint!r}"
    )

    rules = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]["Rules"]
    algorithms = [r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules]
    assert algorithms == ["AES256"], (
        f"storage bucket default encryption rules name {algorithms!r}, expected ['AES256']"
    )

    key = f"{ctx.unique_name('sim2real-xsvc-enc-')}/probe.txt"
    body = f"plain upload for {key}".encode()
    put = s3.put_object(Bucket=bucket, Key=key, Body=body)
    ctx.on_cleanup(lambda k=key: s3.delete_object(Bucket=bucket, Key=k))
    assert put.get("ServerSideEncryption") == "AES256", (
        f"PutObject with no SSE header answered ServerSideEncryption "
        f"{put.get('ServerSideEncryption')!r}, expected the bucket default 'AES256'"
    )

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head.get("ServerSideEncryption") == "AES256", (
        f"HeadObject reports ServerSideEncryption {head.get('ServerSideEncryption')!r}, "
        f"expected 'AES256'"
    )
    got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert got == body, f"the stored object reads back as {got!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
