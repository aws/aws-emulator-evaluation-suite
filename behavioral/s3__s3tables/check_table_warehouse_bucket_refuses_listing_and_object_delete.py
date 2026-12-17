"""table-warehouse-bucket-refuses-listing-and-object-delete."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "table-warehouse-bucket-refuses-listing-and-object-delete"
GROUP = "table-storage"
SERVICES = ["s3", "s3tables"]

_WAREHOUSE = re.compile(r"^s3://[a-z0-9-]+--table-s3$")
_PAYLOAD = b"order_id=7\n"


def _refused(fn) -> tuple:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _quiet(undo, *absent):
    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return call


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A table's warehouse bucket accepts object writes and reads but refuses ListObjectsV2 (405)
    and DeleteObject (403) although the same caller deletes from an ordinary bucket; the refused
    delete leaves the object readable and unchanged.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/developerguide/developing-s3-tables-APIs.html
    """
    s3t = ctx.client("s3tables")
    s3 = ctx.client("s3")
    bucket_arn = s3t.create_table_bucket(
        name=ctx.unique_name("sim2real-whdeny-"), tags={"sim2real": "warehouse-refusals"}
    )["arn"]
    ctx.on_cleanup(_quiet(lambda: s3t.delete_table_bucket(tableBucketARN=bucket_arn), "NotFoundException"))
    assert re.match(r"^arn:aws[-a-z0-9]*:s3tables:[-a-z0-9]+:[0-9]{12}:bucket/[a-z0-9_-]{3,63}$", bucket_arn), (
        f"table bucket ARN has unexpected shape: {bucket_arn!r}"
    )

    s3t.create_namespace(tableBucketARN=bucket_arn, namespace=["sales"])
    ctx.on_cleanup(_quiet(
        lambda: s3t.delete_namespace(tableBucketARN=bucket_arn, namespace="sales"), "NotFoundException"
    ))
    s3t.create_table(
        tableBucketARN=bucket_arn, namespace="sales", name="orders", format="ICEBERG",
        metadata={"iceberg": {"schema": {"fields": [{"name": "order_id", "type": "long"}]}}},
    )
    drop_table = _quiet(
        lambda: s3t.delete_table(tableBucketARN=bucket_arn, namespace="sales", name="orders"),
        "NotFoundException",
    )
    ctx.on_cleanup(drop_table)
    warehouse = s3t.get_table(tableBucketARN=bucket_arn, namespace="sales", name="orders")["warehouseLocation"]
    assert _WAREHOUSE.match(warehouse), f"warehouseLocation has unexpected shape: {warehouse!r}"
    bucket = urlparse(warehouse).netloc

    key = "data/refusal-control.txt"
    put = s3.put_object(Bucket=bucket, Key=key, Body=_PAYLOAD)
    # The object goes with its table: deleting the table removes the warehouse's objects.
    ctx.on_cleanup(drop_table)
    assert put["ResponseMetadata"]["HTTPStatusCode"] == 200, f"PutObject answered {put['ResponseMetadata']!r}"

    for label, call in (
        ("ListObjectsV2", lambda: s3.list_objects_v2(Bucket=bucket)),
        ("ListObjectsV2 under data/", lambda: s3.list_objects_v2(Bucket=bucket, Prefix="data/")),
    ):
        got = _refused(call)
        assert got == ("MethodNotAllowed", "The specified method is not allowed against this resource.", 405), (
            f"{label} on the warehouse bucket answered {got!r}"
        )

    # The same caller deletes an object in an ordinary bucket, so the warehouse refusal below is
    # the table storage's own restriction and not a policy denying this caller s3:DeleteObject.
    plain = ctx.unique_name("whctl-")
    create = {"Bucket": plain}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_quiet(lambda: s3.delete_bucket(Bucket=plain), "NoSuchBucket"))
    s3.put_object(Bucket=plain, Key=key, Body=_PAYLOAD)
    ctx.on_cleanup(_quiet(lambda: s3.delete_object(Bucket=plain, Key=key), "NoSuchBucket"))
    removed = s3.delete_object(Bucket=plain, Key=key)
    assert removed["ResponseMetadata"]["HTTPStatusCode"] == 204, (
        f"DeleteObject on an ordinary bucket answered {removed['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    gone = _refused(lambda: s3.head_object(Bucket=plain, Key=key))
    assert gone[0] == "404" and gone[2] == 404, f"HeadObject after the ordinary delete answered {gone!r}"

    got = _refused(lambda: s3.delete_object(Bucket=bucket, Key=key))
    assert got == ("AccessDenied", "Access Denied", 403), f"DeleteObject on the warehouse answered {got!r}"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert (head["ContentLength"], head["ETag"]) == (len(_PAYLOAD), put["ETag"]), (
        f"after the refused delete HeadObject reports length {head['ContentLength']!r} and ETag "
        f"{head['ETag']!r}; the object was written with {len(_PAYLOAD)} bytes and ETag {put['ETag']!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert body == _PAYLOAD, f"after the refused delete GetObject returned {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
