"""directory-bucket-delete-objects-with-a-wrong-size-rejected-for-that-key-only."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-objects-with-a-wrong-size-rejected-for-that-key-only"
GROUP = "conditional-deletes"
SERVICES = ["s3"]

# Directory buckets are created in a single Availability Zone, given by its AZ ID.
_DIRECTORY_AZ = {"us-east-1": "use1-az4", "us-east-2": "use2-az2", "us-west-2": "usw2-az1"}
_PRECONDITION = "At least one of the pre-conditions you specified did not hold"


def _listing(data, bucket: str) -> list[str]:
    names = []
    for page in data.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        names.extend(entry["Key"] for entry in page.get("Contents", []))
    return sorted(names)


def _discard_bucket(control, data, bucket: str) -> None:
    """Remove leftover objects and the bucket; NoSuchBucket is the only tolerated answer."""
    try:
        for name in _listing(data, bucket):
            data.delete_object(Bucket=bucket, Key=name)
        control.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a directory-bucket DeleteObjects, an identifier whose Size differs from its object gets a
    412 Precondition Failed entry for that key alone; matching Size and LastModifiedTime ones delete.
    """
    zone = _DIRECTORY_AZ.get(ctx.region)
    if zone is None:
        raise AssertionError(f"this check lists no directory-bucket AZ ID for region {ctx.region!r}")
    control = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-bkdel-')}--{zone}--x-s3"
    control.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _discard_bucket(control, data, bucket))

    bodies = {"batch/alpha.csv": b"a,1\n", "batch/bravo.csv": b"b,22\nb,23\n", "batch/charlie.csv": b"c,333\n"}
    for name, body in bodies.items():
        data.put_object(Bucket=bucket, Key=name, Body=body)
    charlie_modified = data.head_object(Bucket=bucket, Key="batch/charlie.csv")["LastModified"]

    result = data.delete_objects(
        Bucket=bucket,
        Delete={
            "Objects": [
                {"Key": "batch/alpha.csv", "Size": len(bodies["batch/alpha.csv"])},
                {"Key": "batch/bravo.csv", "Size": len(bodies["batch/bravo.csv"]) - 1},
                {"Key": "batch/charlie.csv", "LastModifiedTime": charlie_modified},
            ],
            "Quiet": False,
        },
    )
    deleted = sorted(d["Key"] for d in result.get("Deleted", []))
    assert deleted == ["batch/alpha.csv", "batch/charlie.csv"], (
        f"DeleteObjects reported {deleted!r} deleted, expected the two matching identifiers only"
    )
    errors = [(e.get("Key"), e.get("Code"), e.get("Message")) for e in result.get("Errors", [])]
    assert errors == [("batch/bravo.csv", "412 Precondition Failed", _PRECONDITION)], (
        f"DeleteObjects reported errors {errors!r}, expected one 412 Precondition Failed entry for the "
        f"identifier whose Size was one byte short"
    )

    remaining = _listing(data, bucket)
    assert remaining == ["batch/bravo.csv"], f"after the batch the bucket lists {remaining!r}"
    bravo = data.get_object(Bucket=bucket, Key="batch/bravo.csv")["Body"].read()
    assert bravo == bodies["batch/bravo.csv"], f"the refused object now reads {bravo!r}"

    retry = data.delete_objects(
        Bucket=bucket,
        Delete={"Objects": [{"Key": "batch/bravo.csv", "Size": len(bodies["batch/bravo.csv"])}]},
    )
    retried = [d["Key"] for d in retry.get("Deleted", [])]
    assert retried == ["batch/bravo.csv"] and not retry.get("Errors"), (
        f"the batch with bravo's true Size deleted {retried!r} with errors {retry.get('Errors')!r}"
    )
    final = _listing(data, bucket)
    assert final == [], f"the bucket still lists {final!r} after every identifier matched"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
