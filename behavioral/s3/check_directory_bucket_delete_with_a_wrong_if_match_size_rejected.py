"""directory-bucket-delete-with-a-wrong-if-match-size-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-a-wrong-if-match-size-rejected"
GROUP = "conditional-deletes"
SERVICES = ["s3"]

# Directory buckets are zonal; these are AZ IDs where S3 Express One Zone is offered.
_EXPRESS_ZONE = {"us-east-1": "use1-az4", "us-east-2": "use2-az1", "us-west-2": "usw2-az1"}
_PRECONDITION_MESSAGE = "At least one of the pre-conditions you specified did not hold"


def _refusal(fn):
    """(code, HTTP status, message) of the error fn() raises; a success is a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message")
    raise AssertionError(f"the conditional delete was expected to be refused but returned {answer!r}")


def _head_status(s3, bucket: str, key: str) -> int:
    """HTTP status of HeadObject: 200 while the object exists, the error status otherwise."""
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _drop_bucket(control, data, bucket: str) -> None:
    """Delete every remaining object, then the directory bucket; only NoSuchBucket means gone."""
    try:
        listed = data.list_objects_v2(Bucket=bucket).get("Contents", [])
        if listed:
            data.delete_objects(
                Bucket=bucket, Delete={"Objects": [{"Key": o["Key"]} for o in listed]}
            )
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _make_directory_bucket(ctx, control, data) -> str:
    zone = _EXPRESS_ZONE.get(ctx.region)
    if zone is None:
        raise AssertionError(f"no S3 Express One Zone AZ ID is listed for region {ctx.region!r}")
    bucket = f"{ctx.unique_name('sim2real-szdel-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _drop_bucket(control, data, bucket))
    return bucket


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a directory bucket, DeleteObject whose x-amz-if-match-size differs from the object's size
    is refused with 412 and the object survives; the same delete with the true size removes it.
    """
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = _make_directory_bucket(ctx, control, data)

    key = "reports/size-guarded.txt"
    body = b"size guarded payload for a conditional delete"
    data.put_object(Bucket=bucket, Key=key, Body=body)

    refused = _refusal(
        lambda: data.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(body) + 1)
    )
    assert refused == ("PreconditionFailed", 412, _PRECONDITION_MESSAGE), (
        f"a delete conditioned on size {len(body) + 1} for a {len(body)}-byte object answered "
        f"{refused!r}, expected PreconditionFailed/412 with the precondition message"
    )

    head = data.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(body), (
        f"after the refused delete HeadObject reports {head['ContentLength']!r} bytes, "
        f"expected the object to survive with {len(body)}"
    )
    stored = data.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert stored == body, f"after the refused delete the object reads {stored!r}, expected {body!r}"

    done = data.delete_object(Bucket=bucket, Key=key, IfMatchSize=len(body))
    status = done["ResponseMetadata"]["HTTPStatusCode"]
    assert status == 204, f"the delete conditioned on the true size answered {status!r}, expected 204"

    after = _head_status(data, bucket, key)
    assert after == 404, f"HeadObject after the matching conditional delete answered {after!r}, expected 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
